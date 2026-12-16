"""Core VM sniping engine with rate-limit, quota, lock, pause, and dry-run controls."""

from __future__ import annotations

import fcntl
import json
import logging
import os
import random
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import RuntimePaths, append_block_to_config_file, is_placeholder
from .eosctl import EosctlClient, EosctlResult
from .notifier import Notifier
from .provisioner import StateStore, provision_vm

LOG = logging.getLogger("eos-sniper")

EXIT_AUTH_ERROR = 4

_TERMINAL_NET_STATES = frozenset({"deleting", "deleted", "error", "failed"})
_BROAD_CIDRS = frozenset({"0.0.0.0/0", "::/0", "any", "*"})
_INBOUND_DIRECTIONS = frozenset({"", "in", "inbound", "ingress", "both", "any"})
_BOOTSTRAP_RETRY_COOLDOWN_SEC = 300.0
_COOLDOWN_LOG_THROTTLE_SEC = 300.0
_VM_SYNC_BURST_STALE_SEC = 30.0
_VM_SYNC_IDLE_STALE_SEC = 300.0


class SingleInstanceLock:
    """Prevent duplicate sniper processes in the same working directory."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: int | None = None

    def acquire(self) -> bool:
        if self._fd is not None:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), flags, 0o600)
        locked = False
        try:
            for attempt in range(3):
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError:
                    if attempt < 2:
                        time.sleep(0.05)
            if not locked:
                os.close(fd)
                return False

            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            payload = json.dumps(
                {"pid": os.getpid(), "started_at": datetime.now(timezone.utc).isoformat()}
            )
            os.write(fd, payload.encode("utf-8"))
            os.fsync(fd)
            self._fd = fd
            return True
        except Exception:
            if locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def read_holder(self) -> dict[str, Any] | None:
        if not self.lock_path.exists():
            return None
        try:
            data = json.loads(self.lock_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def is_locked(self) -> bool | None:
        """Return True if locked, False if unlocked/absent, or None if permission denied."""
        if not self.lock_path.exists():
            return False
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.lock_path), flags)
        except PermissionError:
            return None
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True
        finally:
            os.close(fd)


def _acl_rule_is_broad_inbound(rule: dict[str, Any]) -> bool:
    direction = str(rule.get("direction") or "").strip().lower()
    if direction not in _INBOUND_DIRECTIONS:
        return False

    for field in ("sources", "source_ips", "source_cidrs"):
        vals = rule.get(field)
        if isinstance(vals, list) and vals:
            norm = {str(v).strip().lower() for v in vals}
            if not (norm & _BROAD_CIDRS):
                return False

    for field in ("destinations", "destination_ips", "destination_cidrs"):
        vals = rule.get(field)
        if isinstance(vals, list) and vals:
            norm = {str(v).strip().lower() for v in vals}
            if not (norm & _BROAD_CIDRS):
                return False

    return True


def _acl_rule_matches_port(rule: dict[str, Any], target_port: int) -> bool:
    ports = rule.get("destination_ports")
    if ports is None or ports == []:
        # Empty/omitted destination_ports on a TCP allow rule means all ports
        return True
    if not isinstance(ports, list):
        ports = [ports]

    for entry in ports:
        if isinstance(entry, bool):
            continue
        if isinstance(entry, int):
            if entry == target_port:
                return True
        elif isinstance(entry, str):
            s = entry.strip().lower()
            if s in ("*", "any"):
                return True
            if "-" in s:
                parts = s.split("-", 1)
                try:
                    lo, hi = int(parts[0].strip()), int(parts[1].strip())
                    if lo <= target_port <= hi:
                        return True
                except ValueError:
                    continue
            else:
                try:
                    if int(s) == target_port:
                        return True
                except ValueError:
                    continue
        elif isinstance(entry, dict):
            lo_raw = entry.get("from", entry.get("start", entry.get("min")))
            hi_raw = entry.get("to", entry.get("end", entry.get("max")))
            if lo_raw is not None and hi_raw is not None:
                try:
                    if int(lo_raw) <= target_port <= int(hi_raw):
                        return True
                except (TypeError, ValueError):
                    continue
            elif entry.get("port") is not None:
                try:
                    if int(entry["port"]) == target_port:
                        return True
                except (TypeError, ValueError):
                    continue
    return False


class SniperEngine:
    """Controlled EOS Cloud VM sniper loop."""

    def __init__(
        self,
        cfg: dict[str, Any],
        paths: RuntimePaths,
        client: EosctlClient,
        notifier: Notifier,
        store: StateStore,
        dry_run: bool = False,
        once: bool = False,
        stop_event: threading.Event | None = None,
        force_stop_event: threading.Event | None = None,
    ) -> None:
        self.cfg = cfg
        self.paths = paths
        self.client = client
        self.notifier = notifier
        self.store = store
        self.dry_run = dry_run
        self.once = once
        self.stop_event = stop_event or threading.Event()
        self.force_stop_event = force_stop_event

        # Product availability cooldown map: (block_id, product_id) -> monotonic expiry ts
        self._product_cooldowns: dict[tuple[str, str], float] = {}
        # Throttled log timestamps for fully cooled-down / unbootstrapped blocks
        self._cooldown_log_ts: dict[str, float] = {}
        self._bootstrap_cooldowns: dict[str, float] = {}
        # Product metadata cache: product_id -> {"id", "name", "ram_gb", "active", "block_ids", "architecture"}
        self._product_meta: dict[str, dict[str, Any]] = {}
        self._product_catalog_loaded: bool = False
        self._probe_cursor = 0

    # ---- Filtering & sleep helpers ----

    @staticmethod
    def _has_valid_network_id(block_cfg: dict[str, Any]) -> bool:
        nid = str(block_cfg.get("network_id") or "").strip()
        return bool(nid) and not is_placeholder(nid)

    def _is_arch_allowed(self, arch: str | None) -> bool:
        allowed = self.cfg["filters"]["allowed_architectures"]
        if not allowed or not arch:
            return True
        return arch.strip().lower() in allowed

    def _is_block_allowed(self, block_name: str, block_id: str) -> bool:
        inc = self.cfg["filters"]["include_blocks"]
        exc = self.cfg["filters"]["exclude_blocks"]
        if inc and block_name not in inc and block_id not in inc:
            return False
        if exc and (block_name in exc or block_id in exc):
            return False
        return True

    def _sleep_jittered(self, base_sec: float, min_sec: float | None = None) -> None:
        ratio = self.cfg["rate_limit"]["jitter_ratio"]
        floor = max(0.0, float(min_sec)) if min_sec is not None else None
        effective_base = max(base_sec, floor) if floor is not None else max(0.0, base_sec)

        if ratio > 0 and effective_base > 0:
            delta = effective_base * ratio
            if floor is not None:
                # Positive-only jitter so we never sleep less than server Retry-After
                delay = effective_base + random.uniform(0.0, delta)
            else:
                delay = max(0.5, effective_base + random.uniform(-delta, delta))
        else:
            delay = effective_base

        if floor is not None:
            delay = max(delay, floor)
        self.stop_event.wait(delay)

    def _should_log_throttled(self, key: str, interval_sec: float = _COOLDOWN_LOG_THROTTLE_SEC) -> bool:
        now = time.monotonic()
        last = self._cooldown_log_ts.get(key, -1e9)
        if (now - last) >= interval_sec:
            self._cooldown_log_ts[key] = now
            return True
        return False

    # ---- Product catalog & cooldown helpers ----

    def _refresh_product_catalog(self) -> bool:
        res = self.client.list_products()
        if not res.ok or not isinstance(res.data, list):
            return False
        meta: dict[str, dict[str, Any]] = {}
        for p in res.data:
            if not isinstance(p, dict):
                continue
            pid = p.get("id")
            if not pid:
                continue
            ram_mib = p.get("ram_size") or 0
            meta[pid] = {
                "id": pid,
                "name": p.get("name", pid),
                "ram_gb": float(ram_mib) / 1024.0 if ram_mib else 0.0,
                "active": bool(p.get("active", True)),
                "block_ids": list(p.get("block_ids") or []),
                "architecture": str(p.get("architecture") or "").strip().lower(),
            }
        self._product_meta = meta
        self._product_catalog_loaded = True
        return True

    def _product_ram_gb(self, prod: dict[str, Any]) -> float:
        if prod.get("ram_gb"):
            try:
                val = float(prod["ram_gb"])
                if val > 0:
                    return val
            except (TypeError, ValueError):
                pass
        meta = self._product_meta.get(prod["id"])
        if meta and meta.get("ram_gb"):
            return float(meta["ram_gb"])
        return 0.0

    def _is_product_on_cooldown(self, block_id: str, product_id: str) -> bool:
        until = self._product_cooldowns.get((block_id, product_id), 0.0)
        return time.monotonic() < until

    def _mark_product_unavailable(self, block_id: str, product_id: str, product_name: str, block_name: str) -> None:
        cd = self.cfg["rate_limit"]["product_unavailable_cooldown_sec"]
        self._product_cooldowns[(block_id, product_id)] = time.monotonic() + cd
        LOG.warning(
            "Product %s (%s) reported unavailable on block %s; skipping for %.0fs.",
            product_name,
            product_id,
            block_name,
            cd,
        )

    def _any_configured_product_fits_memory(self, remaining_gib: float) -> bool:
        """Check across ALL configured active products whether any can fit remaining org memory."""
        if remaining_gib <= 0:
            return False
        for cfg_p in self.cfg["products"]:
            pid = cfg_p["id"]
            if self._product_meta and pid in self._product_meta and not self._product_meta[pid].get("active", True):
                continue
            ram = self._product_ram_gb(cfg_p)
            # Conservative when RAM metadata is unavailable: do not prematurely declare quota exhausted
            if ram <= 0 or ram <= remaining_gib:
                return True
        return False

    def _resolve_products_for_block(
        self,
        block_id: str,
        refresh: bool = False,
        block_arch: str | None = None,
    ) -> list[dict[str, Any]]:
        if refresh or not self._product_catalog_loaded:
            self._refresh_product_catalog()
        if not self._product_meta:
            return list(self.cfg["products"])

        norm_arch = (block_arch or "").strip().lower()
        by_name: dict[str, list[dict[str, Any]]] = {}
        for pid, p in self._product_meta.items():
            if not p.get("active"):
                continue
            bids = p.get("block_ids") or []
            if bids and block_id not in bids:
                continue
            p_arch = p.get("architecture") or ""
            if norm_arch and p_arch and p_arch != norm_arch:
                continue
            by_name.setdefault(p["name"], []).append(
                {"name": p["name"], "id": pid, "ram_gb": p["ram_gb"]}
            )

        matched: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for cfg_p in self.cfg["products"]:
            cid = cfg_p["id"]
            cname = cfg_p["name"]
            chosen: dict[str, Any] | None = None

            # 1. Prefer explicit configured product_id if active and valid for this block/arch
            if cid in self._product_meta:
                meta = self._product_meta[cid]
                bids = meta.get("block_ids") or []
                m_arch = meta.get("architecture") or ""
                valid_here = (
                    bool(meta.get("active"))
                    and (not bids or block_id in bids)
                    and (not norm_arch or not m_arch or m_arch == norm_arch)
                )
                if valid_here:
                    chosen = {
                        "name": cname,
                        "id": cid,
                        "ram_gb": meta["ram_gb"] or self._product_ram_gb(cfg_p),
                    }
                elif cname in by_name:
                    # Configured ID is inactive or bound to another block; try active same-name replacement for this block
                    chosen = by_name[cname][0]
                # Otherwise intentionally omit explicitly inactive / wrong-block product
            elif cname in by_name:
                chosen = by_name[cname][0]
            else:
                chosen = cfg_p

            if chosen is not None and chosen["id"] not in seen_ids:
                seen_ids.add(chosen["id"])
                matched.append(chosen)

        return matched

    # ---- Bootstrap new/unconfigured block, network & ACL ----

    def _wait_network_ready(self, net_id: str, block_name: str, timeout_sec: float = 120.0) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout_sec
        poll_delay = 2.0
        while time.monotonic() < deadline and not self.stop_event.is_set():
            detail = self.client.get_network(net_id)
            if detail.ok and isinstance(detail.data, dict):
                poll_delay = 2.0
                status = str(detail.data.get("status") or "").strip().lower()
                if status == "ready":
                    return detail.data
                if status in _TERMINAL_NET_STATES:
                    LOG.error("Network %s in block %s entered terminal state %r.", net_id, block_name, status)
                    return None
            elif detail.error_kind == "rate_limit":
                poll_delay = min(max(poll_delay * 2.0, detail.retry_after_sec or 4.0), 30.0)
                if detail.retry_after_sec:
                    poll_delay = max(poll_delay, detail.retry_after_sec)
                LOG.warning("Rate limited polling network %s; backing off %.1fs", net_id, poll_delay)
            self.stop_event.wait(poll_delay)
        return None

    def _ensure_block_bootstrapped(
        self,
        block_obj: dict[str, Any],
        existing_bcfg: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        block_id = block_obj["id"]
        block_name = block_obj.get("name") or (existing_bcfg.get("name") if existing_bcfg else None) or block_id[:8]
        boot = self.cfg["bootstrap"]

        if not boot["auto_bootstrap_network"]:
            LOG.info(
                "Block %s (%s) has no configured network and bootstrap.auto_bootstrap_network=false; checking existing networks only.",
                block_name,
                block_id,
            )

        nets_res = self.client.list_networks()
        if not nets_res.ok or not isinstance(nets_res.data, list):
            LOG.warning(
                "Failed to list networks while bootstrapping block %s (kind=%s): %s; aborting bootstrap to avoid duplicate networks.",
                block_name,
                nets_res.error_kind,
                nets_res.stderr,
            )
            return None

        net_obj: dict[str, Any] | None = None
        pending_net: dict[str, Any] | None = None
        for n in nets_res.data:
            if not isinstance(n, dict) or n.get("block_id") != block_id:
                continue
            status = str(n.get("status") or "").strip().lower()
            if status in _TERMINAL_NET_STATES:
                continue
            if status == "ready":
                net_obj = n
                LOG.info("Reusing existing ready network %s (%s) in block %s", n.get("name"), n.get("id"), block_name)
                break
            if pending_net is None and n.get("id"):
                pending_net = n

        if net_obj is None and pending_net is not None:
            pid = pending_net["id"]
            LOG.info(
                "Found in-progress network %s (%s, status=%s) in block %s; waiting for ready...",
                pending_net.get("name"),
                pid,
                pending_net.get("status"),
                block_name,
            )
            if self.dry_run:
                net_obj = pending_net
            else:
                net_obj = self._wait_network_ready(pid, block_name)
                if net_obj is None:
                    LOG.error("Existing network %s in block %s did not become ready in time", pid, block_name)
                    return None

        if net_obj is None:
            if not boot["auto_bootstrap_network"]:
                LOG.info("No ready network in block %s and auto_bootstrap_network=false; skipping block.", block_name)
                return None
            net_name = f"net-{block_name}"
            LOG.info("Creating network %s in block %s...", net_name, block_name)
            self.notifier.send(
                f"🆕 [eos-sniper] 初始化 Block 网络: {block_name} ({block_id})\n"
                f"架构: {block_obj.get('architecture')} | ACL策略: {boot['acl_policy']}\n"
                f"正在自动创建网络..."
            )
            created = self.client.create_network(block_id=block_id, name=net_name)
            if not created.ok or not isinstance(created.data, dict) or not created.data.get("id"):
                LOG.error("Failed to create network in block %s: %s", block_name, created.stderr)
                return None
            net_id = created.data["id"]
            if self.dry_run:
                net_obj = created.data
            else:
                net_obj = self._wait_network_ready(net_id, block_name)
                if net_obj is None:
                    LOG.error("Network %s in block %s did not become ready in time", net_id, block_name)
                    return None

        net_id = net_obj["id"]
        acl_ids = net_obj.get("acl_ids") or []
        acl_id = acl_ids[0] if acl_ids else ""

        acl_policy = boot["acl_policy"]
        if acl_id and acl_policy in ("ssh_only", "allow_all"):
            self._ensure_acl_policy(acl_id=acl_id, block_name=block_name, policy=acl_policy)
        elif not acl_id and acl_policy in ("ssh_only", "allow_all"):
            LOG.warning("Network %s in block %s returned no acl_ids; skipping ACL policy %s.", net_id, block_name, acl_policy)

        new_bcfg = {
            "name": block_name,
            "block_id": block_id,
            "network_id": net_id,
            "acl_id": acl_id,
        }
        if existing_bcfg is not None:
            existing_bcfg["name"] = block_name
            existing_bcfg["network_id"] = net_id
            existing_bcfg["acl_id"] = acl_id
            result_bcfg = existing_bcfg
        else:
            if not any(b.get("block_id") == block_id for b in self.cfg["blocks"]):
                self.cfg["blocks"].append(new_bcfg)
            result_bcfg = new_bcfg

        if not self.dry_run:
            try:
                append_block_to_config_file(self.paths.config_path, new_bcfg)
            except (OSError, ValueError) as exc:
                LOG.warning(
                    "Failed to persist bootstrapped block %s to %s (continuing in memory): %s",
                    block_name,
                    self.paths.config_path,
                    exc,
                )
        LOG.info("Block %s ready (network=%s, acl_policy=%s).", block_name, net_id, acl_policy)
        return result_bcfg

    def _ensure_acl_policy(self, acl_id: str, block_name: str, policy: str) -> None:
        rules_res = self.client.list_acl_rules()
        if not rules_res.ok or not isinstance(rules_res.data, list):
            LOG.warning(
                "Failed to list ACL rules for %s (%s): %s; skipping ACL bootstrap to avoid duplicate rules.",
                acl_id,
                block_name,
                rules_res.stderr,
            )
            return
        rules = [r for r in rules_res.data if isinstance(r, dict)]
        sshd_port_int = int(self.cfg["ssh"]["sshd_port"])
        sshd_port = str(sshd_port_int)

        if policy == "allow_all":
            exists = any(
                r.get("acl_id") == acl_id
                and str(r.get("action") or "").strip().lower() == "allow"
                and str(r.get("protocol") or "").strip().lower() == "any"
                and _acl_rule_is_broad_inbound(r)
                for r in rules
            )
            if not exists:
                res = self.client.create_acl_rule(
                    acl_id=acl_id, name="allow-all-any", action="allow", protocol="any"
                )
                if res.ok:
                    LOG.info("Applied ACL policy allow_all on %s (%s)", acl_id, block_name)
                else:
                    LOG.warning("Failed to add allow-all ACL rule on %s: %s", block_name, res.stderr)
        elif policy == "ssh_only":
            exists = any(
                r.get("acl_id") == acl_id
                and str(r.get("action") or "").strip().lower() == "allow"
                and str(r.get("protocol") or "").strip().lower() in ("tcp", "any")
                and _acl_rule_is_broad_inbound(r)
                and (
                    str(r.get("protocol") or "").strip().lower() == "any"
                    or _acl_rule_matches_port(r, sshd_port_int)
                )
                for r in rules
            )
            if not exists:
                res = self.client.create_acl_rule(
                    acl_id=acl_id,
                    name=f"allow-ssh-{sshd_port}",
                    action="allow",
                    protocol="tcp",
                    destination_ports=[sshd_port],
                )
                if res.ok:
                    LOG.info("Applied ACL policy ssh_only (TCP/%s) on %s (%s)", sshd_port, acl_id, block_name)
                else:
                    LOG.warning("Failed to add SSH ACL rule on %s: %s", block_name, res.stderr)

    # ---- Ambiguous create reconciliation ----

    def _reconcile_created_vm(self, vm_name: str, block_id: str) -> dict[str, Any] | None:
        if self.dry_run:
            return None
        res = self.client.list_vms()
        if not res.ok or not isinstance(res.data, list):
            LOG.warning("Reconciliation list_vms failed after ambiguous create of %s: %s", vm_name, res.stderr)
            return None
        for v in res.data:
            if not isinstance(v, dict):
                continue
            if v.get("name") == vm_name and v.get("block_id") == block_id and v.get("id"):
                return v
        return None

    # ---- Attempt VM creation with smart fallback & quota detection ----

    def try_create_vm(
        self,
        block_cfg: dict[str, Any],
        vm_name: str,
        allow_fallback: bool,
        refresh_products: bool = False,
        block_arch: str | None = None,
        max_attempts: int | None = None,
        attempt_counter: list[int] | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, str | None, EosctlResult | None]:
        """
        Try creating a VM across candidate products.

        Returns: (vm_obj, product_name, fail_reason, last_result)
        """
        block_id = block_cfg["block_id"]
        block_name = block_cfg.get("name") or block_id[:8]

        if not self._has_valid_network_id(block_cfg):
            if self._should_log_throttled(f"no_net:{block_id}"):
                LOG.warning("Skipping VM create on block %s: missing/placeholder network_id.", block_name)
            return None, None, "missing_network", None

        products = self._resolve_products_for_block(block_id, refresh=refresh_products, block_arch=block_arch)
        if not products:
            if self._should_log_throttled(f"no_prods:{block_id}"):
                LOG.warning("No active configured products are eligible for block %s.", block_name)
            return None, None, "no_active_products", None

        available_candidates = [
            p for p in products if not self._is_product_on_cooldown(block_id, p["id"])
        ]
        if not available_candidates:
            if self._should_log_throttled(f"cooldown:{block_id}"):
                LOG.info("All configured products are currently on unavailable cooldown for block %s.", block_name)
            return None, None, "all_products_cooldown", None

        remaining_mem_cap: float | None = None
        last_res: EosctlResult | None = None
        saw_product_unavailable = False
        saw_org_mem_limit = False
        stopped_early = False

        for idx, prod in enumerate(available_candidates):
            if self.stop_event.is_set():
                stopped_early = True
                break
            if idx > 0 and not allow_fallback:
                break
            if max_attempts is not None and attempt_counter is not None and attempt_counter[0] >= max_attempts:
                stopped_early = True
                break

            prod_ram = self._product_ram_gb(prod)
            if remaining_mem_cap is not None and prod_ram > 0 and prod_ram > remaining_mem_cap:
                LOG.info(
                    "Skipping %s (%.1f GiB) > remaining org memory %.1f GiB",
                    prod["name"],
                    prod_ram,
                    remaining_mem_cap,
                )
                continue

            if attempt_counter is not None:
                attempt_counter[0] += 1

            LOG.info(
                "Attempting VM create: name=%s block=%s product=%s (%s) disk=%dMB image=%s",
                vm_name,
                block_name,
                prod["name"],
                prod["id"],
                self.cfg["disk_size_mb"],
                self.cfg.get("image_name") or self.cfg["image_id"],
            )
            res = self.client.create_vm(
                block_id=block_id,
                product_id=prod["id"],
                image_id=self.cfg["image_id"],
                network_id=block_cfg["network_id"],
                disk_size_mb=self.cfg["disk_size_mb"],
                name=vm_name,
            )
            last_res = res

            if res.ok and isinstance(res.data, dict) and res.data.get("id"):
                LOG.info(
                    "SUCCESS! Created VM %s (id=%s, product=%s, block=%s)%s",
                    vm_name,
                    res.data["id"],
                    prod["name"],
                    block_name,
                    " [DRY-RUN]" if res.dry_run else "",
                )
                self.notifier.send(
                    f"🚀 [eos-sniper] 抢到机器啦！正在自动绑定公网 IP 和配置 SSH...\n"
                    f"名称: {vm_name} | 规格: {prod['name']} | 区域: {block_name}\n"
                    f"VM ID: {res.data['id']}"
                )
                return res.data, prod["name"], None, res

            # Timeout or rc=0 with unparsed output may have succeeded server-side: reconcile, never blindly duplicate
            if res.ok or res.error_kind == "timeout":
                LOG.warning(
                    "Ambiguous VM create outcome for %s on %s (%s); reconciling via list_vms to prevent duplicates.",
                    vm_name,
                    block_name,
                    res.error_kind or "rc=0 missing id",
                )
                reconciled = self._reconcile_created_vm(vm_name=vm_name, block_id=block_id)
                if reconciled is not None:
                    LOG.info(
                        "RECONCILED! Adopted VM %s (id=%s, product=%s, block=%s) after ambiguous create.",
                        vm_name,
                        reconciled["id"],
                        prod["name"],
                        block_name,
                    )
                    self.notifier.send(
                        f"🚀 [eos-sniper] 抢到机器啦（超时回查确认）！正在自动绑定公网 IP 和配置 SSH...\n"
                        f"名称: {vm_name} | 规格: {prod['name']} | 区域: {block_name}\n"
                        f"VM ID: {reconciled['id']}"
                    )
                    return reconciled, prod["name"], None, res
                return None, None, "ambiguous_timeout", res

            if res.error_kind == "rate_limit":
                return None, None, "rate_limit", res

            if res.error_kind == "auth_error":
                return None, None, "auth_error", res

            if res.error_kind == "block_unavailable":
                LOG.info("Block %s unavailable (createNotAvailable).", block_name)
                return None, None, "unavailable", res

            if res.error_kind == "conflict":
                LOG.warning("VM create conflict for %s on %s: %s", vm_name, block_name, res.stderr)
                return None, None, "conflict", res

            if res.error_kind == "product_unavailable":
                saw_product_unavailable = True
                self._mark_product_unavailable(block_id, prod["id"], prod["name"], block_name)
                if allow_fallback:
                    continue
                return None, None, "product_unavailable", res

            if res.error_kind == "org_memory_limit":
                saw_org_mem_limit = True
                rem = res.remaining_memory_gib
                LOG.warning(
                    "Organization memory limit reached on %s with %s (remainingMemoryGib=%s).",
                    block_name,
                    prod["name"],
                    rem,
                )
                if rem is not None and rem <= 0:
                    return None, None, "quota_exhausted", res
                if rem is not None:
                    remaining_mem_cap = rem
                    if not self._any_configured_product_fits_memory(rem):
                        return None, None, "quota_exhausted", res
                    if allow_fallback:
                        can_fit_here = any(
                            self._product_ram_gb(cand) <= 0 or self._product_ram_gb(cand) <= rem
                            for cand in available_candidates[idx + 1 :]
                        )
                        if can_fit_here:
                            LOG.info("Remaining org memory is %.1f GiB; trying smaller fallback product...", rem)
                            continue
                        return None, None, "org_memory_insufficient_here", res
                    return None, None, "org_memory_insufficient_for_primary", res
                # rem is None (unparsed): try fallback if allowed before declaring quota_exhausted
                if allow_fallback and idx + 1 < len(available_candidates):
                    LOG.info("Remaining org memory unknown; trying smaller fallback product...")
                    continue
                if len(self.cfg["products"]) > 1 and not allow_fallback:
                    return None, None, "org_memory_insufficient_for_primary", res
                return None, None, "quota_exhausted", res

            if res.error_kind == "quota_exceeded":
                LOG.warning("Organization quota exceeded: %s", res.stderr)
                return None, None, "quota_exhausted", res

            LOG.warning(
                "VM create failed for %s on %s with %s: rc=%s err=%s",
                vm_name,
                block_name,
                prod["name"],
                res.returncode,
                res.stderr,
            )
            if allow_fallback and idx + 1 < len(available_candidates):
                LOG.info("Trying fallback product %s on %s...", available_candidates[idx + 1]["name"], block_name)
                continue
            return None, None, "error", res

        if all(self._is_product_on_cooldown(block_id, p["id"]) for p in products):
            return None, None, "all_products_cooldown", last_res
        if stopped_early:
            if self.stop_event.is_set():
                return None, None, "interrupted", last_res
            if saw_org_mem_limit:
                return None, None, "org_memory_insufficient_here", last_res
            return None, None, "attempts_exhausted", last_res
        if remaining_mem_cap is not None:
            if not self._any_configured_product_fits_memory(remaining_mem_cap):
                return None, None, "quota_exhausted", last_res
            return None, None, ("product_unavailable" if saw_product_unavailable else "org_memory_insufficient_here"), last_res
        if saw_org_mem_limit and not saw_product_unavailable:
            return None, None, "quota_exhausted", last_res
        return None, None, "error", last_res

    # ---- Main controlled loop ----

    def run(self) -> int:
        lock = SingleInstanceLock(self.paths.lock_path)
        if not self.dry_run and not lock.acquire():
            holder = lock.read_holder()
            LOG.error("Another eos-sniper instance is already running in %s (holder=%s). Exiting.", self.paths.workdir, holder)
            return 3

        try:
            return self._run_locked()
        finally:
            lock.release()

    def _run_locked(self) -> int:
        cfg = self.cfg
        rl = cfg["rate_limit"]
        safety = cfg["safety"]
        boot = cfg["bootstrap"]

        target_count = int(cfg["target_count"])
        count_mode = cfg["count_mode"]
        max_new = int(cfg["max_new_vms_per_run"])
        poll_interval = float(rl["poll_interval_sec"])
        probe_interval = float(rl["direct_probe_interval_sec"])
        max_backoff = float(rl["max_backoff_sec"])
        create_cooldown = float(rl["create_cooldown_sec"])
        max_attempts_per_cycle = int(rl["max_create_attempts_per_cycle"])
        max_runtime = float(safety["max_runtime_sec"])

        blocks_by_id: dict[str, dict[str, Any]] = {}
        for b in cfg["blocks"]:
            if self._is_block_allowed(b.get("name", ""), b["block_id"]):
                blocks_by_id[b["block_id"]] = b
            else:
                LOG.info("Skipping configured block %s due to include/exclude filter.", b.get("name") or b["block_id"])

        LOG.info("=" * 64)
        LOG.info(
            "eos-sniper starting! mode=%s target=%d (%s) max_new=%s products=%s disk=%dMB image=%s",
            "DRY-RUN" if self.dry_run else "LIVE",
            target_count,
            count_mode,
            max_new if max_new > 0 else "unlimited",
            " -> ".join(p["name"] for p in cfg["products"]),
            cfg["disk_size_mb"],
            cfg.get("image_name") or cfg["image_id"],
        )
        LOG.info(
            "Controls: poll=%.1fs (±%.0f%% jitter), direct_probe=%s, max_backoff=%.0fs, "
            "auto_discover=%s, auto_net=%s, acl=%s, stop_on_quota=%s",
            poll_interval,
            rl["jitter_ratio"] * 100,
            f"{probe_interval:.0f}s" if probe_interval > 0 else "off",
            max_backoff,
            boot["auto_discover_blocks"],
            boot["auto_bootstrap_network"],
            boot["acl_policy"],
            safety["stop_on_quota_exhausted"],
        )
        LOG.info("Monitored blocks: %s", ", ".join(b.get("name", b["block_id"]) for b in blocks_by_id.values()) or "(auto-discover)")
        LOG.info("=" * 64)

        self._refresh_product_catalog()

        vms_res = self.client.list_vms()
        if not vms_res.ok or not isinstance(vms_res.data, list):
            LOG.error("Initial VM list failed (kind=%s): %s", vms_res.error_kind, vms_res.stderr)
            if vms_res.error_kind == "auth_error" and safety["stop_on_auth_error"]:
                return EXIT_AUTH_ERROR
            return 2

        existing: list[dict[str, Any]] = [v for v in vms_res.data if isinstance(v, dict)]
        existing_count = len(existing)
        new_created = 0
        created_vm_ids: set[str] = set()
        created_vm_names: set[str] = set()
        created_vm_block: dict[str, str] = {}
        used_names: set[str] = {v["name"] for v in existing if v.get("name")}
        block_vm_counts: dict[str, int] = {bid: 0 for bid in blocks_by_id}
        for v in existing:
            bid = v.get("block_id")
            if bid in block_vm_counts:
                block_vm_counts[bid] += 1
        last_vm_sync_ts = time.monotonic()

        def sync_vms_state() -> None:
            nonlocal existing, existing_count, used_names, last_vm_sync_ts
            res = self.client.list_vms()
            if not res.ok or not isinstance(res.data, list):
                return
            live_vms = [v for v in res.data if isinstance(v, dict)]
            existing = live_vms
            live_ids = {v.get("id") for v in live_vms if v.get("id")}
            external_vms = [v for v in live_vms if v.get("id") not in created_vm_ids]
            existing_count = len(external_vms)
            used_names = ({v["name"] for v in live_vms if v.get("name")} | created_vm_names | used_names)
            new_counts: dict[str, int] = {bid: 0 for bid in blocks_by_id}
            for v in live_vms:
                bid = v.get("block_id")
                if bid in new_counts:
                    new_counts[bid] += 1
            for vid in created_vm_ids - live_ids:
                bid = created_vm_block.get(vid)
                if bid in new_counts:
                    new_counts[bid] += 1
            block_vm_counts.clear()
            block_vm_counts.update(new_counts)
            last_vm_sync_ts = time.monotonic()

        def current_progress() -> int:
            return existing_count + new_created if count_mode == "total" else new_created

        def can_create_more() -> bool:
            if current_progress() >= target_count:
                return False
            if max_new > 0 and new_created >= max_new:
                return False
            return True

        LOG.info("Existing VMs: %d | Progress (%s): %d/%d", existing_count, count_mode, current_progress(), target_count)

        if cfg["notifications"].get("notify_on_start") and can_create_more():
            self.notifier.send(
                f"▶️ [eos-sniper] 已启动 ({'DRY-RUN' if self.dry_run else 'LIVE'})\n"
                f"目标: {current_progress()}/{target_count} ({count_mode}) | 规格: {' -> '.join(p['name'] for p in cfg['products'])}"
            )

        provision_threads: list[threading.Thread] = []
        ignored_blocks: set[str] = set()
        new_block_ids: set[str] = set()
        poll_backoff = poll_interval
        create_backoff = poll_interval
        last_probe_ts = time.monotonic()  # Do not fire probe immediately at t=0
        start_mono = time.monotonic()
        cycle = 0
        consecutive_errors = 0
        consecutive_poll_auth_errors = 0
        consecutive_create_auth_errors = 0
        alerted_down = False
        alerted_auth = False
        was_paused = False
        stop_reason = "target_reached"

        def next_vm_name() -> str:
            n = 1
            while True:
                cand = f"{cfg['vm_name_prefix']}-{n}"
                if cand not in used_names:
                    used_names.add(cand)
                    return cand
                n += 1

        def record_created_vm(vm_obj: dict[str, Any], bcfg: dict[str, Any], prod_name: str, vm_name: str) -> None:
            nonlocal new_created, provision_threads
            new_created += 1
            vid = vm_obj.get("id")
            if vid:
                created_vm_ids.add(vid)
                created_vm_block[vid] = bcfg["block_id"]
            created_vm_names.add(vm_name)
            block_vm_counts[bcfg["block_id"]] = block_vm_counts.get(bcfg["block_id"], 0) + 1
            provision_threads = [t for t in provision_threads if t.is_alive()]
            t = threading.Thread(
                target=provision_vm,
                args=(
                    self.client,
                    self.notifier,
                    self.store,
                    cfg,
                    vm_obj,
                    bcfg,
                    prod_name,
                    self.stop_event,
                    self.force_stop_event,
                ),
                daemon=False,
            )
            t.start()
            provision_threads.append(t)

        def handle_auth_failure(source: str, count: int, stderr: str) -> bool:
            """Return True if circuit breaker should stop the engine."""
            nonlocal alerted_auth
            threshold = safety["auth_error_threshold"]
            LOG.error("Auth error on %s (%d/%d): %s", source, count, threshold, stderr)
            if count >= threshold:
                if not alerted_auth:
                    alerted_auth = True
                    if safety["stop_on_auth_error"]:
                        self.notifier.send(
                            f"🔐 [eos-sniper] {source} 认证连续失败 {count} 次，已自动停止，请检查凭据或重新 eosctl login：\n{stderr}"
                        )
                    else:
                        self.notifier.send(
                            f"🔐 [eos-sniper] {source} 认证连续失败 {count} 次（stop_on_auth_error=false，继续重试中），请检查凭据：\n{stderr}"
                        )
                return bool(safety["stop_on_auth_error"])
            return False

        try:
            while can_create_more() and not self.stop_event.is_set():
                if max_runtime > 0 and (time.monotonic() - start_mono) >= max_runtime:
                    stop_reason = "max_runtime_reached"
                    LOG.info("Max runtime %.0fs reached; stopping cleanly.", max_runtime)
                    break

                # Pause control via .sniper.paused file
                if self.paths.pause_path.exists():
                    if not was_paused:
                        was_paused = True
                        LOG.info("PAUSED (%s exists). Run `sniper.py resume` to continue.", self.paths.pause_path)
                    self.stop_event.wait(2.0)
                    if self.once:
                        stop_reason = "paused"
                        break
                    continue
                if was_paused:
                    was_paused = False
                    LOG.info("RESUMED sniping loop; refreshing VM list...")
                    sync_vms_state()
                    if not can_create_more():
                        break

                cycle += 1
                blocks_res = self.client.list_blocks()
                if not blocks_res.ok or not isinstance(blocks_res.data, list):
                    consecutive_errors += 1
                    if blocks_res.error_kind == "auth_error":
                        consecutive_poll_auth_errors += 1
                        if handle_auth_failure("block list", consecutive_poll_auth_errors, blocks_res.stderr):
                            stop_reason = "auth_error"
                            break
                    else:
                        consecutive_poll_auth_errors = 0

                    retry_after = blocks_res.retry_after_sec
                    if blocks_res.error_kind == "rate_limit":
                        poll_backoff = min(max(poll_backoff * 2.0, poll_interval * 2.0), max_backoff)
                        sleep_target = max(poll_backoff, retry_after or 0.0)
                        LOG.warning("Rate limited on block list; backing off %.1fs", sleep_target)
                    else:
                        poll_backoff = min(max(poll_backoff * 1.5, 5.0), max_backoff)
                        sleep_target = poll_backoff
                        retry_after = None
                        LOG.warning("Block list error (%s); retrying in %.1fs", blocks_res.stderr, sleep_target)

                    if consecutive_errors >= 3 and not alerted_down:
                        alerted_down = True
                        self.notifier.send(
                            f"⚠️ [eos-sniper] 连续 {consecutive_errors} 次拉取 Block 失败：\n{blocks_res.stderr}\n请检查状态。"
                        )
                    if self.once:
                        stop_reason = "once_error"
                        break
                    self._sleep_jittered(sleep_target, min_sec=retry_after)
                    continue

                if alerted_down:
                    alerted_down = False
                    self.notifier.send("✅ [eos-sniper] API 已恢复正常，继续盯盘。")
                consecutive_errors = 0
                consecutive_poll_auth_errors = 0
                if consecutive_create_auth_errors == 0:
                    alerted_auth = False
                poll_backoff = poll_interval

                blocks_resp = [b for b in blocks_res.data if isinstance(b, dict)]
                live_blocks_map = {b["id"]: b for b in blocks_resp if b.get("id")}

                # 1. Bootstrap any pre-configured blocks missing network_id
                now_mono = time.monotonic()
                for bid, bcfg in list(blocks_by_id.items()):
                    if self._has_valid_network_id(bcfg):
                        continue
                    live_b = live_blocks_map.get(bid)
                    if not live_b:
                        continue
                    if not self._is_arch_allowed(live_b.get("architecture")):
                        continue
                    if now_mono < self._bootstrap_cooldowns.get(bid, 0.0):
                        continue
                    bootstrapped = self._ensure_block_bootstrapped(live_b, existing_bcfg=bcfg)
                    if bootstrapped:
                        blocks_by_id[bid] = bootstrapped
                        self._bootstrap_cooldowns.pop(bid, None)
                    else:
                        self._bootstrap_cooldowns[bid] = time.monotonic() + _BOOTSTRAP_RETRY_COOLDOWN_SEC

                # 2. Optional auto-discovery of newly added blocks
                if boot["auto_discover_blocks"]:
                    now_mono = time.monotonic()
                    for b in blocks_resp:
                        bid = b.get("id")
                        bname = b.get("name") or (bid[:8] if bid else "")
                        if not bid or bid in blocks_by_id or bid in ignored_blocks:
                            continue
                        if now_mono < self._bootstrap_cooldowns.get(bid, 0.0):
                            continue
                        if not self._is_block_allowed(bname, bid):
                            ignored_blocks.add(bid)
                            continue
                        arch = (b.get("architecture") or "").lower()
                        if not self._is_arch_allowed(arch):
                            ignored_blocks.add(bid)
                            LOG.info(
                                "Ignoring discovered block %s (arch=%s not in %s).",
                                bname,
                                arch,
                                cfg["filters"]["allowed_architectures"],
                            )
                            continue
                        bcfg = self._ensure_block_bootstrapped(b)
                        if bcfg:
                            blocks_by_id[bid] = bcfg
                            block_vm_counts[bid] = sum(1 for v in existing if v.get("block_id") == bid)
                            new_block_ids.add(bid)
                            self._bootstrap_cooldowns.pop(bid, None)
                        elif not boot["auto_bootstrap_network"]:
                            ignored_blocks.add(bid)
                        else:
                            self._bootstrap_cooldowns[bid] = time.monotonic() + _BOOTSTRAP_RETRY_COOLDOWN_SEC

                open_blocks: list[tuple[dict[str, Any], str | None]] = []
                status_parts: list[str] = []
                for b in blocks_resp:
                    bid = b.get("id")
                    if not bid or bid not in blocks_by_id:
                        continue
                    b_arch = b.get("architecture")
                    if not self._is_arch_allowed(b_arch):
                        continue
                    actions = b.get("_actions") or []
                    has_vm_create = "vms:_create" in actions
                    status_parts.append(f"{b.get('name')}={'OPEN' if has_vm_create else 'closed'}")
                    if has_vm_create:
                        bcfg = blocks_by_id[bid]
                        if self._has_valid_network_id(bcfg):
                            open_blocks.append((bcfg, b_arch))
                        elif self._should_log_throttled(f"open_no_net:{bid}"):
                            LOG.warning(
                                "Block %s is OPEN but has no valid network_id; skipping until bootstrapped.",
                                bcfg.get("name") or bid,
                            )

                attempt_counter = [0]
                quota_hit = False
                auth_hit = False
                cycle_sleep_sec = poll_backoff
                cycle_min_sleep_sec: float | None = None
                did_probe_rate_limit = False

                if open_blocks:
                    # Periodically refresh VM list before entering an open-block burst
                    if (time.monotonic() - last_vm_sync_ts) >= _VM_SYNC_BURST_STALE_SEC:
                        sync_vms_state()
                        if not can_create_more():
                            break

                    # Check if any open block has non-cooldown products before logging OPEN BLOCK DETECTED every 3s
                    any_block_ready = any(
                        any(
                            not self._is_product_on_cooldown(bc["block_id"], p["id"])
                            for p in self._resolve_products_for_block(bc["block_id"], refresh=False, block_arch=ba)
                        )
                        for bc, ba in open_blocks
                    )
                    if any_block_ready or self._should_log_throttled("open_all_cooldown"):
                        LOG.info("OPEN BLOCK DETECTED! %s", ", ".join(status_parts))

                    active_open = list(open_blocks)
                    while (
                        active_open
                        and can_create_more()
                        and not self.stop_event.is_set()
                        and attempt_counter[0] < max_attempts_per_cycle
                    ):
                        active_open.sort(key=lambda item: block_vm_counts.get(item[0]["block_id"], 0))
                        bcfg, b_arch = active_open[0]
                        bid = bcfg["block_id"]
                        need_refresh = bid in new_block_ids
                        vm_name = next_vm_name()
                        vm_obj, prod_name, fail_reason, last_res = self.try_create_vm(
                            bcfg,
                            vm_name,
                            allow_fallback=True,
                            refresh_products=need_refresh,
                            block_arch=b_arch,
                            max_attempts=max_attempts_per_cycle,
                            attempt_counter=attempt_counter,
                        )
                        if need_refresh and self._product_catalog_loaded:
                            new_block_ids.discard(bid)

                        if vm_obj and prod_name:
                            create_backoff = poll_interval
                            consecutive_create_auth_errors = 0
                            alerted_auth = False
                            record_created_vm(vm_obj, bcfg, prod_name, vm_name)
                            if can_create_more() and attempt_counter[0] < max_attempts_per_cycle:
                                self.stop_event.wait(create_cooldown)
                        else:
                            if fail_reason not in ("conflict", "ambiguous_timeout"):
                                used_names.discard(vm_name)

                            if fail_reason != "auth_error":
                                consecutive_create_auth_errors = 0

                            if fail_reason == "rate_limit":
                                retry_after = last_res.retry_after_sec if last_res else None
                                create_backoff = min(max(create_backoff * 2.0, poll_interval * 2.0), max_backoff)
                                cycle_sleep_sec = max(create_backoff, retry_after or 0.0)
                                cycle_min_sleep_sec = retry_after
                                LOG.warning("Rate limited during create; backing off %.1fs", cycle_sleep_sec)
                                break
                            if fail_reason != "rate_limit":
                                create_backoff = poll_interval

                            if fail_reason == "quota_exhausted" and safety["stop_on_quota_exhausted"]:
                                quota_hit = True
                                break
                            if fail_reason == "auth_error":
                                consecutive_create_auth_errors += 1
                                err_text = last_res.stderr if last_res else "authentication failed"
                                if handle_auth_failure("VM create", consecutive_create_auth_errors, err_text):
                                    auth_hit = True
                                    break

                            # Exclude failed block for the remainder of this cycle so healthy blocks aren't starved
                            active_open.pop(0)
                else:
                    now = time.monotonic()
                    if (now - last_vm_sync_ts) >= _VM_SYNC_IDLE_STALE_SEC:
                        sync_vms_state()
                        if not can_create_more():
                            break

                    if cycle == 1 or cycle % 20 == 0:
                        LOG.info(
                            "[cycle %d] %s | VMs: %d/%d (new=%d)",
                            cycle,
                            ", ".join(status_parts) or "no matching blocks",
                            current_progress(),
                            target_count,
                            new_created,
                        )

                    # Optional periodic direct probe (round-robin ONE eligible block per interval)
                    if probe_interval > 0 and blocks_by_id and (now - last_probe_ts) >= probe_interval:
                        probe_candidates: list[tuple[dict[str, Any], str | None]] = []
                        for bid, bcfg in blocks_by_id.items():
                            live_b = live_blocks_map.get(bid)
                            if not live_b:
                                continue
                            b_arch = live_b.get("architecture")
                            if not self._is_arch_allowed(b_arch):
                                continue
                            if not self._has_valid_network_id(bcfg):
                                continue
                            prods = self._resolve_products_for_block(bid, refresh=False, block_arch=b_arch)
                            if not any(not self._is_product_on_cooldown(bid, p["id"]) for p in prods):
                                continue
                            probe_candidates.append((bcfg, b_arch))

                        if probe_candidates:
                            probe_candidates.sort(
                                key=lambda item: (block_vm_counts.get(item[0]["block_id"], 0), item[0]["block_id"])
                            )
                            bcfg, b_arch = probe_candidates[self._probe_cursor % len(probe_candidates)]
                            self._probe_cursor += 1
                            bid = bcfg["block_id"]
                            need_refresh = bid in new_block_ids
                            vm_name = next_vm_name()
                            vm_obj, prod_name, fail_reason, last_res = self.try_create_vm(
                                bcfg,
                                vm_name,
                                allow_fallback=False,
                                refresh_products=need_refresh,
                                block_arch=b_arch,
                            )
                            if need_refresh and self._product_catalog_loaded:
                                new_block_ids.discard(bid)

                            if vm_obj and prod_name:
                                create_backoff = poll_interval
                                consecutive_create_auth_errors = 0
                                alerted_auth = False
                                record_created_vm(vm_obj, bcfg, prod_name, vm_name)
                            else:
                                if fail_reason not in ("conflict", "ambiguous_timeout"):
                                    used_names.discard(vm_name)
                                if fail_reason != "auth_error":
                                    consecutive_create_auth_errors = 0

                                if fail_reason == "rate_limit":
                                    did_probe_rate_limit = True
                                    retry_after = last_res.retry_after_sec if last_res else None
                                    create_backoff = min(max(create_backoff * 2.0, poll_interval * 2.0), max_backoff)
                                    cycle_sleep_sec = max(create_backoff, retry_after or 0.0)
                                    cycle_min_sleep_sec = retry_after
                                    LOG.warning("Rate limited during direct probe; backing off %.1fs", cycle_sleep_sec)
                                else:
                                    create_backoff = poll_interval

                                if fail_reason == "quota_exhausted" and safety["stop_on_quota_exhausted"]:
                                    quota_hit = True
                                elif fail_reason == "auth_error":
                                    consecutive_create_auth_errors += 1
                                    err_text = last_res.stderr if last_res else "authentication failed"
                                    if handle_auth_failure("direct probe", consecutive_create_auth_errors, err_text):
                                        auth_hit = True
                            last_probe_ts = time.monotonic()
                        else:
                            last_probe_ts = now

                if quota_hit:
                    stop_reason = "quota_exhausted"
                    LOG.warning("Organization quota exhausted; stopping sniper cleanly.")
                    self.notifier.send(
                        f"🛑 [eos-sniper] 组织配额已满（orgMemoryLimitReached / quotaExceeded），已自动停机避免继续刷接口。\n"
                        f"当前进度: {current_progress()}/{target_count} (本次新开 {new_created} 台)"
                    )
                    break

                if auth_hit:
                    stop_reason = "auth_error"
                    LOG.error("Authentication error threshold reached; stopping sniper cleanly.")
                    break

                if self.once:
                    stop_reason = "once_complete"
                    break

                if can_create_more() and not self.stop_event.is_set():
                    self._sleep_jittered(cycle_sleep_sec, min_sec=cycle_min_sleep_sec)
                    if did_probe_rate_limit:
                        last_probe_ts = time.monotonic()
        finally:
            if self.stop_event.is_set():
                LOG.info(
                    "Shutdown signal received (force=%s).",
                    bool(self.force_stop_event and self.force_stop_event.is_set()),
                )
            if provision_threads:
                LOG.info("Waiting for %d provisioning thread(s) to finish...", len(provision_threads))
                for t in provision_threads:
                    t.join()

        if self.stop_event.is_set() and stop_reason == "target_reached" and can_create_more():
            stop_reason = "signal"

        if not can_create_more():
            target_reached = current_progress() >= target_count
            if target_reached:
                LOG.info(
                    "ALL DONE! Progress %d/%d (new=%d). State file: %s",
                    current_progress(),
                    target_count,
                    new_created,
                    self.paths.provisioned_path,
                )
                if cfg["notifications"].get("notify_on_stop") and new_created > 0:
                    self.notifier.send(
                        f"✅ [eos-sniper] 已达到目标数量 ({current_progress()}/{target_count}，本次新开 {new_created} 台)，任务结束。"
                    )
            else:
                LOG.info(
                    "Per-run cap reached (max_new_vms_per_run=%d). Progress %d/%d (new=%d). State file: %s",
                    max_new,
                    current_progress(),
                    target_count,
                    new_created,
                    self.paths.provisioned_path,
                )
                if cfg["notifications"].get("notify_on_stop") and new_created > 0:
                    self.notifier.send(
                        f"✅ [eos-sniper] 已达到单次运行新建上限 ({new_created}/{max_new}，当前进度 {current_progress()}/{target_count})，任务结束。"
                    )
            return 0

        LOG.info(
            "Sniper stopped (reason=%s, progress=%d/%d, new=%d).",
            stop_reason,
            current_progress(),
            target_count,
            new_created,
        )
        if stop_reason == "auth_error":
            return EXIT_AUTH_ERROR
        return 0 if stop_reason in ("signal", "once_complete", "quota_exhausted", "max_runtime_reached", "paused") else 1


def install_signal_handlers(
    stop_event: threading.Event,
    force_stop_event: threading.Event | None = None,
) -> None:
    """Install signal-safe two-stage shutdown handlers (no logging/I/O inside handler)."""

    def _handle(_signum, _frame):
        if not stop_event.is_set():
            stop_event.set()
        elif force_stop_event is not None and not force_stop_event.is_set():
            force_stop_event.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
