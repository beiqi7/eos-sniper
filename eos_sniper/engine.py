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

from .config import RuntimePaths, append_block_to_config_file
from .eosctl import EosctlClient, EosctlResult
from .notifier import Notifier
from .provisioner import StateStore, provision_vm

LOG = logging.getLogger("eos-sniper")


class SingleInstanceLock:
    """Prevent duplicate sniper processes in the same working directory."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: int | None = None

    def acquire(self) -> bool:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        os.ftruncate(fd, 0)
        payload = json.dumps(
            {"pid": os.getpid(), "started_at": datetime.now(timezone.utc).isoformat()}
        )
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
        self._fd = fd
        return True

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
            return json.loads(self.lock_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def is_locked(self) -> bool:
        if not self.lock_path.exists():
            return False
        try:
            fd = os.open(str(self.lock_path), os.O_RDWR)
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
    ) -> None:
        self.cfg = cfg
        self.paths = paths
        self.client = client
        self.notifier = notifier
        self.store = store
        self.dry_run = dry_run
        self.once = once
        self.stop_event = stop_event or threading.Event()

        # Product availability cooldown map: (block_id, product_id) -> monotonic expiry ts
        self._product_cooldowns: dict[tuple[str, str], float] = {}
        # Product metadata cache: product_id -> {"name", "ram_gb", "active", "block_ids"}
        self._product_meta: dict[str, dict[str, Any]] = {}
        self._probe_cursor = 0

    # ---- Filtering helpers ----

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

    def _sleep_jittered(self, base_sec: float) -> None:
        ratio = self.cfg["rate_limit"]["jitter_ratio"]
        if ratio > 0 and base_sec > 0:
            delta = base_sec * ratio
            delay = max(0.5, base_sec + random.uniform(-delta, delta))
        else:
            delay = max(0.0, base_sec)
        self.stop_event.wait(delay)

    def _refresh_product_catalog(self) -> None:
        res = self.client.list_products()
        if not res.ok or not isinstance(res.data, list):
            return
        meta: dict[str, dict[str, Any]] = {}
        for p in res.data:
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
            }
        self._product_meta = meta

    def _product_ram_gb(self, prod: dict[str, Any]) -> float:
        if prod.get("ram_gb"):
            try:
                return float(prod["ram_gb"])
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

    def _resolve_products_for_block(self, block_id: str, refresh: bool = False) -> list[dict[str, Any]]:
        if refresh or not self._product_meta:
            self._refresh_product_catalog()
        if not self._product_meta:
            return list(self.cfg["products"])

        by_name: dict[str, dict[str, Any]] = {}
        for pid, p in self._product_meta.items():
            if not p.get("active"):
                continue
            bids = p.get("block_ids") or []
            if not bids or block_id in bids:
                by_name[p["name"]] = {"name": p["name"], "id": pid, "ram_gb": p["ram_gb"]}

        matched: list[dict[str, Any]] = []
        for cfg_p in self.cfg["products"]:
            if cfg_p["name"] in by_name:
                matched.append(by_name[cfg_p["name"]])
            elif cfg_p["id"] in self._product_meta:
                meta = self._product_meta[cfg_p["id"]]
                if meta.get("active"):
                    matched.append({"name": cfg_p["name"], "id": cfg_p["id"], "ram_gb": meta["ram_gb"]})
            else:
                matched.append(cfg_p)
        return matched or list(self.cfg["products"])

    # ---- Bootstrap new block / network / ACL ----

    def _ensure_block_bootstrapped(self, block_obj: dict[str, Any]) -> dict[str, Any] | None:
        block_id = block_obj["id"]
        block_name = block_obj.get("name") or block_id[:8]
        boot = self.cfg["bootstrap"]

        if not boot["auto_bootstrap_network"]:
            LOG.info("New block %s (%s) discovered, but bootstrap.auto_bootstrap_network=false; checking existing networks only.",
                     block_name, block_id)

        net_obj = None
        nets_res = self.client.list_networks()
        if nets_res.ok and isinstance(nets_res.data, list):
            for n in nets_res.data:
                if n.get("block_id") == block_id:
                    net_obj = n
                    LOG.info("Reusing existing network %s (%s) in block %s", n.get("name"), n.get("id"), block_name)
                    break

        if net_obj is None:
            if not boot["auto_bootstrap_network"]:
                LOG.info("No existing network in block %s and auto_bootstrap_network=false; skipping block.", block_name)
                return None
            net_name = f"net-{block_name}"
            LOG.info("Creating network %s in block %s...", net_name, block_name)
            self.notifier.send(
                f"🆕 [eos-sniper] 发现新 Block: {block_name} ({block_id})\n"
                f"架构: {block_obj.get('architecture')} | ACL策略: {boot['acl_policy']}\n"
                f"正在自动初始化网络..."
            )
            created = self.client.create_network(block_id=block_id, name=net_name)
            if not created.ok or not isinstance(created.data, dict) or not created.data.get("id"):
                LOG.error("Failed to create network in block %s: %s", block_name, created.stderr)
                return None
            net_id = created.data["id"]
            if self.dry_run:
                net_obj = created.data
            else:
                deadline = time.time() + 120
                while time.time() < deadline and not self.stop_event.is_set():
                    detail = self.client.get_network(net_id)
                    if detail.ok and isinstance(detail.data, dict) and detail.data.get("status") == "ready":
                        net_obj = detail.data
                        break
                    self.stop_event.wait(2.0)
                if net_obj is None:
                    LOG.error("Network %s in block %s did not become ready in time", net_id, block_name)
                    return None

        net_id = net_obj["id"]
        acl_ids = net_obj.get("acl_ids") or []
        acl_id = acl_ids[0] if acl_ids else ""

        acl_policy = boot["acl_policy"]
        if acl_id and acl_policy in ("ssh_only", "allow_all"):
            self._ensure_acl_policy(acl_id=acl_id, block_name=block_name, policy=acl_policy)

        new_bcfg = {
            "name": block_name,
            "block_id": block_id,
            "network_id": net_id,
            "acl_id": acl_id,
        }
        self.cfg["blocks"].append(new_bcfg)
        if not self.dry_run:
            append_block_to_config_file(self.paths.config_path, new_bcfg)
        LOG.info("Block %s ready (network=%s, acl_policy=%s).", block_name, net_id, acl_policy)
        return new_bcfg

    def _ensure_acl_policy(self, acl_id: str, block_name: str, policy: str) -> None:
        rules_res = self.client.list_acl_rules()
        rules = rules_res.data if (rules_res.ok and isinstance(rules_res.data, list)) else []
        sshd_port = str(self.cfg["ssh"]["sshd_port"])

        if policy == "allow_all":
            exists = any(
                r.get("acl_id") == acl_id and r.get("action") == "allow" and r.get("protocol") == "any"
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
                and r.get("action") == "allow"
                and (r.get("protocol") in ("tcp", "any"))
                and (r.get("protocol") == "any" or sshd_port in [str(p) for p in (r.get("destination_ports") or [])])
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

    # ---- Attempt VM creation with smart fallback & quota detection ----

    def try_create_vm(
        self,
        block_cfg: dict[str, Any],
        vm_name: str,
        allow_fallback: bool,
        refresh_products: bool = False,
    ) -> tuple[dict[str, Any] | None, str | None, str | None, EosctlResult | None]:
        """
        Try creating a VM across candidate products.

        Returns: (vm_obj, product_name, fail_reason, last_result)
        fail_reason in {None, 'rate_limit', 'unavailable', 'quota_exhausted', 'auth_error', 'all_products_cooldown', 'error'}
        """
        products = self._resolve_products_for_block(block_cfg["block_id"], refresh=refresh_products)
        available_candidates = [
            p for p in products if not self._is_product_on_cooldown(block_cfg["block_id"], p["id"])
        ]
        if not available_candidates:
            LOG.info("All configured products are currently on unavailable cooldown for block %s.", block_cfg["name"])
            return None, None, "all_products_cooldown", None

        remaining_mem_cap: float | None = None
        last_res: EosctlResult | None = None

        for idx, prod in enumerate(available_candidates):
            if idx > 0 and not allow_fallback:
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

            LOG.info(
                "Attempting VM create: name=%s block=%s product=%s (%s) disk=%dMB image=%s",
                vm_name,
                block_cfg["name"],
                prod["name"],
                prod["id"],
                self.cfg["disk_size_mb"],
                self.cfg.get("image_name") or self.cfg["image_id"],
            )
            res = self.client.create_vm(
                block_id=block_cfg["block_id"],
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
                    block_cfg["name"],
                    " [DRY-RUN]" if res.dry_run else "",
                )
                self.notifier.send(
                    f"🚀 [eos-sniper] 抢到机器啦！正在自动绑定公网 IP 和配置 SSH...\n"
                    f"名称: {vm_name} | 规格: {prod['name']} | 区域: {block_cfg['name']}\n"
                    f"VM ID: {res.data['id']}"
                )
                return res.data, prod["name"], None, res

            if res.error_kind == "rate_limit":
                return None, None, "rate_limit", res

            if res.error_kind == "auth_error":
                return None, None, "auth_error", res

            if res.error_kind == "block_unavailable":
                LOG.info("Block %s unavailable (createNotAvailable).", block_cfg["name"])
                return None, None, "unavailable", res

            if res.error_kind == "product_unavailable":
                self._mark_product_unavailable(block_cfg["block_id"], prod["id"], prod["name"], block_cfg["name"])
                if allow_fallback:
                    continue
                return None, None, "product_unavailable", res

            if res.error_kind == "org_memory_limit":
                rem = res.remaining_memory_gib
                LOG.warning(
                    "Organization memory limit reached on %s with %s (remainingMemoryGib=%s).",
                    block_cfg["name"],
                    prod["name"],
                    rem,
                )
                if rem is not None and rem <= 0:
                    return None, None, "quota_exhausted", res
                if rem is not None and allow_fallback:
                    remaining_mem_cap = rem
                    # Check if any subsequent product fits
                    can_fit_smaller = any(
                        0 < self._product_ram_gb(cand) <= rem for cand in available_candidates[idx + 1 :]
                    )
                    if can_fit_smaller:
                        LOG.info("Remaining org memory is %.1f GiB; trying smaller fallback product...", rem)
                        continue
                return None, None, "quota_exhausted", res

            if res.error_kind == "quota_exceeded":
                LOG.warning("Organization quota exceeded: %s", res.stderr)
                return None, None, "quota_exhausted", res

            LOG.warning(
                "VM create failed for %s on %s with %s: rc=%s err=%s",
                vm_name,
                block_cfg["name"],
                prod["name"],
                res.returncode,
                res.stderr,
            )
            if allow_fallback and idx + 1 < len(available_candidates):
                LOG.info("Trying fallback product %s on %s...", available_candidates[idx + 1]["name"], block_cfg["name"])
                continue
            return None, None, "error", res

        if remaining_mem_cap is not None:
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
            return 2

        existing = vms_res.data
        existing_count = len(existing)
        new_created = 0
        used_names = {v.get("name") for v in existing if v.get("name")}
        block_vm_counts: dict[str, int] = {bid: 0 for bid in blocks_by_id}
        for v in existing:
            bid = v.get("block_id")
            if bid in block_vm_counts:
                block_vm_counts[bid] += 1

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
        backoff = poll_interval
        last_probe_ts = time.monotonic()  # Do not fire probe immediately at t=0
        start_mono = time.monotonic()
        cycle = 0
        consecutive_errors = 0
        consecutive_auth_errors = 0
        alerted_down = False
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
                LOG.info("RESUMED sniping loop.")

            cycle += 1
            blocks_res = self.client.list_blocks()
            if not blocks_res.ok or not isinstance(blocks_res.data, list):
                consecutive_errors += 1
                if blocks_res.error_kind == "auth_error":
                    consecutive_auth_errors += 1
                    LOG.error("Auth error on block list (%d/%d): %s",
                              consecutive_auth_errors, safety["auth_error_threshold"], blocks_res.stderr)
                    if consecutive_auth_errors >= safety["auth_error_threshold"]:
                        self.notifier.send(
                            f"🔐 [eos-sniper] 认证连续失败 {consecutive_auth_errors} 次，已自动停止，请检查凭据或重新 eosctl login：\n{blocks_res.stderr}"
                        )
                        if safety["stop_on_auth_error"]:
                            stop_reason = "auth_error"
                            break
                else:
                    consecutive_auth_errors = 0

                if blocks_res.error_kind == "rate_limit":
                    backoff = min(
                        max(backoff * 2.0, blocks_res.retry_after_sec or 0.0),
                        max_backoff,
                    )
                    LOG.warning("Rate limited on block list; backing off %.1fs", backoff)
                else:
                    backoff = min(max(backoff * 1.5, 5.0), max_backoff)
                    LOG.warning("Block list error (%s); retrying in %.1fs", blocks_res.stderr, backoff)

                if consecutive_errors >= 3 and not alerted_down:
                    alerted_down = True
                    self.notifier.send(
                        f"⚠️ [eos-sniper] 连续 {consecutive_errors} 次拉取 Block 失败：\n{blocks_res.stderr}\n请检查状态。"
                    )
                if self.once:
                    stop_reason = "once_error"
                    break
                self._sleep_jittered(backoff)
                continue

            if alerted_down:
                alerted_down = False
                self.notifier.send("✅ [eos-sniper] API 已恢复正常，继续盯盘。")
            consecutive_errors = 0
            consecutive_auth_errors = 0
            backoff = poll_interval

            blocks_resp = blocks_res.data

            # Optional auto-discovery of newly added blocks
            if boot["auto_discover_blocks"]:
                for b in blocks_resp:
                    bid = b.get("id")
                    bname = b.get("name") or (bid[:8] if bid else "")
                    if not bid or bid in blocks_by_id or bid in ignored_blocks:
                        continue
                    if not self._is_block_allowed(bname, bid):
                        ignored_blocks.add(bid)
                        continue
                    arch = (b.get("architecture") or "").lower()
                    if not self._is_arch_allowed(arch):
                        ignored_blocks.add(bid)
                        LOG.info("Ignoring discovered block %s (arch=%s not in %s).",
                                 bname, arch, cfg["filters"]["allowed_architectures"])
                        continue
                    bcfg = self._ensure_block_bootstrapped(b)
                    if bcfg:
                        blocks_by_id[bid] = bcfg
                        block_vm_counts[bid] = 0
                        new_block_ids.add(bid)

            open_blocks: list[dict[str, Any]] = []
            status_parts: list[str] = []
            for b in blocks_resp:
                bid = b.get("id")
                if bid not in blocks_by_id:
                    continue
                if not self._is_arch_allowed(b.get("architecture")):
                    continue
                actions = b.get("_actions") or []
                has_vm_create = "vms:_create" in actions
                status_parts.append(f"{b.get('name')}={'OPEN' if has_vm_create else 'closed'}")
                if has_vm_create:
                    open_blocks.append(blocks_by_id[bid])

            attempts_this_cycle = 0
            quota_hit = False
            auth_hit = False

            if open_blocks:
                open_blocks.sort(key=lambda bc: block_vm_counts.get(bc["block_id"], 0))
                LOG.info("OPEN BLOCK DETECTED! %s", ", ".join(status_parts))
                for bcfg in open_blocks:
                    while can_create_more() and not self.stop_event.is_set() and attempts_this_cycle < max_attempts_per_cycle:
                        other_open_fewer = any(
                            ob["block_id"] != bcfg["block_id"]
                            and block_vm_counts.get(ob["block_id"], 0) < block_vm_counts.get(bcfg["block_id"], 0)
                            for ob in open_blocks
                        )
                        if other_open_fewer:
                            break

                        attempts_this_cycle += 1
                        vm_name = next_vm_name()
                        vm_obj, prod_name, fail_reason, last_res = self.try_create_vm(
                            bcfg,
                            vm_name,
                            allow_fallback=True,
                            refresh_products=(bcfg["block_id"] in new_block_ids),
                        )
                        if vm_obj and prod_name:
                            new_created += 1
                            block_vm_counts[bcfg["block_id"]] = block_vm_counts.get(bcfg["block_id"], 0) + 1
                            t = threading.Thread(
                                target=provision_vm,
                                args=(self.client, self.notifier, self.store, cfg, vm_obj, bcfg, prod_name, self.stop_event),
                                daemon=False,
                            )
                            t.start()
                            provision_threads.append(t)
                            if can_create_more():
                                self.stop_event.wait(create_cooldown)
                        else:
                            used_names.discard(vm_name)
                            if fail_reason == "rate_limit":
                                backoff = min(
                                    max(backoff * 2.0, (last_res.retry_after_sec if last_res else 0.0) or 0.0),
                                    max_backoff,
                                )
                                LOG.warning("Rate limited during create; backing off %.1fs", backoff)
                                self._sleep_jittered(backoff)
                            elif fail_reason == "quota_exhausted" and safety["stop_on_quota_exhausted"]:
                                quota_hit = True
                            elif fail_reason == "auth_error" and safety["stop_on_auth_error"]:
                                auth_hit = True
                            break
                    if quota_hit or auth_hit or attempts_this_cycle >= max_attempts_per_cycle:
                        break
            else:
                now = time.monotonic()
                if cycle == 1 or cycle % 20 == 0:
                    LOG.info(
                        "[cycle %d] %s | VMs: %d/%d (new=%d)",
                        cycle,
                        ", ".join(status_parts) or "no matching blocks",
                        current_progress(),
                        target_count,
                        new_created,
                    )

                # Optional periodic direct probe (round-robin ONE block per interval to prevent 429 bursts)
                if probe_interval > 0 and blocks_by_id and (now - last_probe_ts) >= probe_interval:
                    last_probe_ts = now
                    ordered = sorted(blocks_by_id.values(), key=lambda bc: block_vm_counts.get(bc["block_id"], 0))
                    bcfg = ordered[self._probe_cursor % len(ordered)]
                    self._probe_cursor += 1
                    vm_name = next_vm_name()
                    vm_obj, prod_name, fail_reason, last_res = self.try_create_vm(
                        bcfg,
                        vm_name,
                        allow_fallback=False,
                        refresh_products=(bcfg["block_id"] in new_block_ids),
                    )
                    if vm_obj and prod_name:
                        new_created += 1
                        block_vm_counts[bcfg["block_id"]] = block_vm_counts.get(bcfg["block_id"], 0) + 1
                        t = threading.Thread(
                            target=provision_vm,
                            args=(self.client, self.notifier, self.store, cfg, vm_obj, bcfg, prod_name, self.stop_event),
                            daemon=False,
                        )
                        t.start()
                        provision_threads.append(t)
                    else:
                        used_names.discard(vm_name)
                        if fail_reason == "rate_limit":
                            backoff = min(
                                max(backoff * 2.0, (last_res.retry_after_sec if last_res else 0.0) or 0.0),
                                max_backoff,
                            )
                            LOG.warning("Rate limited during direct probe; backing off %.1fs", backoff)
                        elif fail_reason == "quota_exhausted" and safety["stop_on_quota_exhausted"]:
                            quota_hit = True
                        elif fail_reason == "auth_error" and safety["stop_on_auth_error"]:
                            auth_hit = True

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
                LOG.error("Authentication failed during VM create; stopping sniper cleanly.")
                self.notifier.send("🔐 [eos-sniper] 创建实例时认证失败，已自动停机，请检查凭据。")
                break

            if self.once:
                stop_reason = "once_complete"
                break

            if can_create_more() and not self.stop_event.is_set():
                self._sleep_jittered(backoff)

        if provision_threads:
            LOG.info("Waiting for %d provisioning thread(s) to finish...", len(provision_threads))
            for t in provision_threads:
                t.join()

        if self.stop_event.is_set() and stop_reason == "target_reached" and can_create_more():
            stop_reason = "signal"

        if not can_create_more():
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
            return 0

        LOG.info("Sniper stopped (reason=%s, progress=%d/%d, new=%d).",
                 stop_reason, current_progress(), target_count, new_created)
        return 0 if stop_reason in ("signal", "once_complete", "quota_exhausted", "max_runtime_reached", "paused") else 1


def install_signal_handlers(stop_event: threading.Event) -> None:
    def _handle(signum, _frame):
        LOG.info("Received signal %s, shutting down gracefully...", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
