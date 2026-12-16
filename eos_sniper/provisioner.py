"""Post-creation VM provisioning: dedicated public IPs and injection-safe SSH setup."""

from __future__ import annotations

import base64
import json
import logging
import os
import shlex
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import atomic_write_json, load_ssh_authorized_keys
from .eosctl import EosctlClient, EosctlResult
from .notifier import Notifier

LOG = logging.getLogger("eos-sniper")

TERMINAL_VM_STATES = frozenset({"error", "failed", "deleted"})
TERMINAL_IP_STATES = frozenset({"error", "failed", "deleted"})


class StateStore:
    """Thread-safe persistent store for provisioned VM records (mode 0600)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()

    def _backup_corrupt(self, reason: str) -> None:
        ts = int(time.time())
        backup = self.path.with_name(f"{self.path.name}.corrupt.{ts}")
        suffix = 1
        while backup.exists():
            backup = self.path.with_name(f"{self.path.name}.corrupt.{ts}.{suffix}")
            suffix += 1
        try:
            os.replace(self.path, backup)
            try:
                os.chmod(backup, 0o600)
            except OSError:
                pass
            LOG.error(
                "State file %s is invalid (%s); backed up to %s before resetting.",
                self.path,
                reason,
                backup,
            )
        except OSError as exc:
            LOG.error(
                "State file %s is invalid (%s) and backup to %s failed: %s",
                self.path,
                reason,
                backup,
                exc,
            )

    def load(self) -> dict[str, Any]:
        with self._lock:
            if not self.path.exists():
                return {"vms": {}}
            try:
                parsed = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception as exc:
                self._backup_corrupt(f"read/parse error: {exc}")
                return {"vms": {}}
            if not isinstance(parsed, dict) or not isinstance(parsed.get("vms"), dict):
                self._backup_corrupt("expected JSON object with 'vms' dict")
                return {"vms": {}}
            return parsed

    def update_vm(self, vm_id: str, patch: dict[str, Any]) -> None:
        with self._lock:
            data = self.load()
            vms = data.setdefault("vms", {})
            rec = vms.get(vm_id)
            if not isinstance(rec, dict):
                rec = {}
            rec.update(patch)
            rec["updated_at"] = datetime.now(timezone.utc).isoformat()
            vms[vm_id] = rec
            atomic_write_json(self.path, data, mode=0o600)


def _is_aborted(force_stop_event: threading.Event | None) -> bool:
    return bool(force_stop_event is not None and force_stop_event.is_set())


def _sleep_or_abort(seconds: float, force_stop_event: threading.Event | None) -> bool:
    """Sleep up to `seconds`. Returns True if interrupted by `force_stop_event`."""
    delay = max(0.0, seconds)
    if force_stop_event is not None:
        return force_stop_event.wait(delay)
    time.sleep(delay)
    return False


def _next_poll_delay(
    res: EosctlResult,
    base_delay: float,
    cur_delay: float,
    max_delay: float = 30.0,
) -> float:
    if res.error_kind == "rate_limit":
        backoff = min(max(cur_delay * 2.0, base_delay * 2.0), max_delay)
        if res.retry_after_sec is not None and res.retry_after_sec > 0:
            backoff = max(backoff, res.retry_after_sec)
        return backoff
    return base_delay


def build_ssh_setup_script(
    authorized_keys: list[str],
    root_password: str,
    allow_password_auth: bool,
    sshd_port: int = 22,
) -> str:
    """
    Build a POSIX-sh, shell-injection-safe provisioning script.

    Both root password and SSH public keys are base64-encoded before interpolation,
    so special characters (quotes, $, backticks, semicolons) cannot break or inject
    shell commands. Newlines and NUL bytes in root_password are rejected explicitly.
    """
    if isinstance(sshd_port, bool):
        raise ValueError(f"Invalid sshd_port: {sshd_port}")
    port = int(sshd_port)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid sshd_port: {sshd_port}")

    if root_password and any(ch in root_password for ch in ("\n", "\r", "\x00")):
        raise ValueError("root_password must not contain newline or NUL characters")

    steps: list[str] = ["set -e", "umask 077"]

    if root_password:
        pw_b64 = base64.b64encode(f"root:{root_password}\n".encode("utf-8")).decode("ascii")
        steps.append(f"printf '%s' '{pw_b64}' | base64 -d | chpasswd")

    if authorized_keys:
        keys_payload = "\n".join(k.strip() for k in authorized_keys if k.strip()) + "\n"
        keys_b64 = base64.b64encode(keys_payload.encode("utf-8")).decode("ascii")
        steps.append(
            "mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
            "(if [ -f /root/.ssh/authorized_keys ]; then "
            "grep -vE 'command=\"[^\"]*(Please login as|rather than the user)' /root/.ssh/authorized_keys "
            "> /root/.ssh/authorized_keys.tmp || true; "
            "mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys; "
            "[ ! -s /root/.ssh/authorized_keys ] || printf '\\n' >> /root/.ssh/authorized_keys; "
            "fi) && "
            f"printf '%s' '{keys_b64}' | base64 -d >> /root/.ssh/authorized_keys && "
            "grep -v '^[[:space:]]*$' /root/.ssh/authorized_keys | sort -u > /root/.ssh/authorized_keys.tmp && "
            "mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys && "
            "chmod 600 /root/.ssh/authorized_keys"
        )

    # Install openssh-server across common Linux distros if missing
    steps.append(
        "if ! command -v sshd >/dev/null 2>&1; then "
        "if command -v apt-get >/dev/null 2>&1; then "
        "export DEBIAN_FRONTEND=noninteractive; "
        "for i in 1 2 3 4 5; do apt-get update -y && apt-get install -y openssh-server && break || sleep 5; done; "
        "elif command -v dnf >/dev/null 2>&1; then dnf install -y openssh-server; "
        "elif command -v yum >/dev/null 2>&1; then yum install -y openssh-server; "
        "elif command -v apk >/dev/null 2>&1; then apk add --no-cache openssh; "
        "elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm openssh; "
        "fi; fi"
    )

    # Ensure privilege separation dir and host keys exist before sshd -t (e.g. Debian/Alpine)
    steps.append(
        "mkdir -p /run/sshd && chmod 755 /run/sshd && "
        "if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then "
        "ssh-keygen -A; "
        "fi"
    )

    permit_root = "yes" if allow_password_auth else "prohibit-password"
    pw_auth = "yes" if allow_password_auth else "no"

    # Drop-in 00-eos-sniper.conf wins OpenSSH first-match-wins over 50-cloud-init.conf / 60-cloudimg-settings.conf
    steps.append(
        "mkdir -p /etc/ssh/sshd_config.d && chmod 755 /etc/ssh/sshd_config.d && "
        f"printf '%s\\n' "
        f"'Port {port}' "
        f"'PermitRootLogin {permit_root}' "
        "'PubkeyAuthentication yes' "
        f"'PasswordAuthentication {pw_auth}' "
        "'KbdInteractiveAuthentication no' "
        "> /etc/ssh/sshd_config.d/00-eos-sniper.conf && "
        "chmod 644 /etc/ssh/sshd_config.d/00-eos-sniper.conf"
    )

    # Ensure /etc/ssh/sshd_config includes /etc/ssh/sshd_config.d/*.conf BEFORE any Match block
    steps.append(
        "if [ -f /etc/ssh/sshd_config ]; then "
        "if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/\\*\\.conf' /etc/ssh/sshd_config; then "
        "(printf 'Include /etc/ssh/sshd_config.d/*.conf\\n' && cat /etc/ssh/sshd_config) > /etc/ssh/sshd_config.tmp && "
        "mv /etc/ssh/sshd_config.tmp /etc/ssh/sshd_config && chmod 644 /etc/ssh/sshd_config; "
        "fi; fi"
    )

    # Guard KbdInteractiveAuthentication compatibility on older OpenSSH (< 8.7) and verify with sshd -t
    steps.append(
        "if command -v sshd >/dev/null 2>&1; then "
        "if ! sshd -t >/dev/null 2>&1; then "
        "sed -i 's/^KbdInteractiveAuthentication /ChallengeResponseAuthentication /' /etc/ssh/sshd_config.d/00-eos-sniper.conf; "
        "if ! sshd -t >/dev/null 2>&1; then "
        "grep -v '^ChallengeResponseAuthentication ' /etc/ssh/sshd_config.d/00-eos-sniper.conf "
        "> /etc/ssh/sshd_config.d/00-eos-sniper.conf.tmp && "
        "mv /etc/ssh/sshd_config.d/00-eos-sniper.conf.tmp /etc/ssh/sshd_config.d/00-eos-sniper.conf && "
        "chmod 644 /etc/ssh/sshd_config.d/00-eos-sniper.conf; "
        "fi; fi; "
        "sshd -t; "
        "fi"
    )

    # Handle systemd socket activation (Ubuntu 22.10+/24.04 ssh.socket) for custom SSH port
    if port != 22:
        steps.append(
            "if command -v systemctl >/dev/null 2>&1 && "
            "{ systemctl is-enabled ssh.socket >/dev/null 2>&1 || systemctl is-active ssh.socket >/dev/null 2>&1; }; then "
            "mkdir -p /etc/systemd/system/ssh.socket.d && chmod 755 /etc/systemd/system/ssh.socket.d && "
            f"printf '%s\\n' '[Socket]' 'ListenStream=' 'ListenStream={port}' "
            "> /etc/systemd/system/ssh.socket.d/00-eos-sniper.conf && "
            "chmod 644 /etc/systemd/system/ssh.socket.d/00-eos-sniper.conf && "
            "systemctl daemon-reload && (systemctl restart ssh.socket || true); "
            "fi"
        )

    steps.append(
        "if command -v systemctl >/dev/null 2>&1; then "
        "(systemctl enable ssh || systemctl enable sshd || true) && "
        "(systemctl restart ssh || systemctl restart sshd || systemctl restart ssh.socket) && "
        "(systemctl is-active ssh || systemctl is-active sshd || systemctl is-active ssh.socket); "
        "elif command -v rc-service >/dev/null 2>&1; then "
        "(rc-update add sshd default || true) && rc-service sshd restart; "
        "else "
        "(service ssh restart || service sshd restart); "
        "fi"
    )

    return " && ".join(steps)


def _wait_for_public_ip_ready(
    client: EosctlClient,
    ip_id: str,
    stop_event: threading.Event,
    timeout_sec: int = 120,
    family: int = 4,
    force_stop_event: threading.Event | None = None,
) -> dict[str, Any] | None:
    if client.dry_run:
        return {
            "id": ip_id,
            "ip": "203.0.113.10" if family == 4 else "2001:db8::10",
            "status": "ready",
        }
    deadline = time.monotonic() + timeout_sec
    poll_delay = 2.0
    while time.monotonic() < deadline and not _is_aborted(force_stop_event):
        res = client.get_public_ip(ip_id)
        if res.ok and isinstance(res.data, dict):
            poll_delay = 2.0
            status = str(res.data.get("status") or "").strip().lower()
            if status == "ready":
                return res.data
            if status in TERMINAL_IP_STATES:
                LOG.error("Public IP %s entered terminal state %r.", ip_id, status)
                return None
        elif res.error_kind == "rate_limit":
            poll_delay = _next_poll_delay(res, 2.0, poll_delay)
            LOG.warning("Rate limited polling public IP %s; backing off %.1fs", ip_id, poll_delay)
        if _sleep_or_abort(poll_delay, force_stop_event):
            return None
    return None


def _is_ip_bound_to_vm(client: EosctlClient, ip_id: str, vm_id: str) -> tuple[bool, str | None]:
    res = client.get_public_ip(ip_id)
    if res.ok and isinstance(res.data, dict) and res.data.get("vm_id") == vm_id:
        return True, res.data.get("ip")
    return False, None


def attach_dedicated_ip(
    client: EosctlClient,
    vm_id: str,
    vm_name: str,
    network_id: str,
    family: int,
    stop_event: threading.Event,
    force_stop_event: threading.Event | None = None,
    pending_ip_ids: list[str] | None = None,
) -> str | None:
    if _is_aborted(force_stop_event):
        return None

    desc = f"{vm_name}-ipv{family}"

    # Reuse if an IP of this family is already attached to this VM
    if not client.dry_run:
        res = client.list_public_ips()
        if res.ok and isinstance(res.data, list):
            for ip_obj in res.data:
                if ip_obj.get("vm_id") == vm_id and str(ip_obj.get("ip_family")) == str(family):
                    LOG.info("[%s] IPv%d already attached: %s", vm_name, family, ip_obj.get("ip"))
                    return ip_obj.get("ip")

    if _is_aborted(force_stop_event):
        return None

    LOG.info("[%s] Creating dedicated public IPv%d in network %s...", vm_name, family, network_id)
    created = client.create_public_ip(family=family, network_id=network_id, description=desc)
    if not created.ok or not isinstance(created.data, dict) or not created.data.get("id"):
        LOG.error("[%s] Failed to create public IPv%d: %s", vm_name, family, created.stderr)
        return None

    ip_id = created.data["id"]
    ready = _wait_for_public_ip_ready(
        client,
        ip_id,
        stop_event=stop_event,
        family=family,
        force_stop_event=force_stop_event,
    )
    if not ready:
        LOG.error("[%s] Public IPv%d (%s) did not become ready in time", vm_name, family, ip_id)
        if pending_ip_ids is not None:
            pending_ip_ids.append(ip_id)
        return None

    ip_addr = ready.get("ip") or created.data.get("ip")
    LOG.info("[%s] Attaching public IPv%d %s (%s) to VM %s...", vm_name, family, ip_addr, ip_id, vm_id)
    retry_delay = 3.0
    for attempt in range(1, 6):
        if _is_aborted(force_stop_event):
            break
        att = client.attach_public_ip(ip_id=ip_id, vm_id=vm_id)
        if att.ok:
            LOG.info("[%s] Attached public IPv%d: %s", vm_name, family, ip_addr)
            return ip_addr
        LOG.warning("[%s] attach-vm IPv%d attempt %d failed: %s", vm_name, family, attempt, att.stderr)
        if not client.dry_run and att.error_kind in ("conflict", "timeout"):
            bound, bound_ip = _is_ip_bound_to_vm(client, ip_id, vm_id)
            if bound:
                LOG.info("[%s] Confirmed public IPv%d already attached: %s", vm_name, family, bound_ip or ip_addr)
                return bound_ip or ip_addr
        retry_delay = _next_poll_delay(att, 3.0, retry_delay)
        if _sleep_or_abort(retry_delay, force_stop_event):
            break

    # Final verification before concluding attachment failed
    if not client.dry_run:
        bound, bound_ip = _is_ip_bound_to_vm(client, ip_id, vm_id)
        if bound:
            LOG.info("[%s] Confirmed public IPv%d attached on final check: %s", vm_name, family, bound_ip or ip_addr)
            return bound_ip or ip_addr

    LOG.error(
        "[%s] Failed to attach public IPv%d (%s, id=%s) to VM %s; recording as pending.",
        vm_name,
        family,
        ip_addr,
        ip_id,
        vm_id,
    )
    if pending_ip_ids is not None:
        pending_ip_ids.append(ip_id)
    return None


def provision_vm(
    client: EosctlClient,
    notifier: Notifier,
    store: StateStore,
    cfg: dict[str, Any],
    vm_info: dict[str, Any],
    block_cfg: dict[str, Any],
    product_name: str,
    stop_event: threading.Event,
    force_stop_event: threading.Event | None = None,
) -> None:
    """Wait for VM boot, attach public IPs, configure SSH safely, and notify."""
    vm_id = vm_info["id"]
    vm_name = vm_info.get("name", vm_id)
    network_id = block_cfg["network_id"]
    ssh_cfg = cfg["ssh"]
    net_cfg = cfg["network"]
    safety_cfg = cfg["safety"]
    notif_cfg = cfg["notifications"]

    if client.dry_run:
        LOG.info(
            "[DRY-RUN] Would provision VM %s (%s) in %s: attach_ipv4=%s attach_ipv6=%s configure_ssh=%s",
            vm_name,
            product_name,
            block_cfg["name"],
            net_cfg["attach_ipv4"],
            net_cfg["attach_ipv6"],
            ssh_cfg["configure_ssh"],
        )
        return

    try:
        _provision_vm_live(
            client=client,
            notifier=notifier,
            store=store,
            cfg=cfg,
            vm_id=vm_id,
            vm_name=vm_name,
            network_id=network_id,
            block_cfg=block_cfg,
            product_name=product_name,
            ssh_cfg=ssh_cfg,
            net_cfg=net_cfg,
            safety_cfg=safety_cfg,
            notif_cfg=notif_cfg,
            stop_event=stop_event,
            force_stop_event=force_stop_event,
        )
    except Exception as exc:
        LOG.exception("[%s] Unexpected error while provisioning VM %s: %s", vm_name, vm_id, exc)
        try:
            store.update_vm(vm_id, {"stage": "error", "error": str(exc)})
        except Exception as store_exc:
            LOG.error("[%s] Failed recording error state for VM %s: %s", vm_name, vm_id, store_exc)
        try:
            notifier.send(
                f"⚠️ [eos-sniper] 实例已创建，但初始化发生异常，请前往控制台检查：\n"
                f"名称: {vm_name} | 区域: {block_cfg['name']} | VM ID: {vm_id}\n"
                f"错误: {exc}"
            )
        except Exception:
            pass


def _provision_vm_live(
    client: EosctlClient,
    notifier: Notifier,
    store: StateStore,
    cfg: dict[str, Any],
    vm_id: str,
    vm_name: str,
    network_id: str,
    block_cfg: dict[str, Any],
    product_name: str,
    ssh_cfg: dict[str, Any],
    net_cfg: dict[str, Any],
    safety_cfg: dict[str, Any],
    notif_cfg: dict[str, Any],
    stop_event: threading.Event,
    force_stop_event: threading.Event | None,
) -> None:
    keys, key_errors = load_ssh_authorized_keys(cfg)
    for kerr in key_errors:
        LOG.warning("[%s] SSH key warning: %s", vm_name, kerr)

    root_password = ssh_cfg.get("root_password") or ""
    sshd_port = int(ssh_cfg.get("sshd_port", 22))
    raw_allow_pw = ssh_cfg.get("allow_password_auth")
    allow_password_auth = (not bool(keys)) if raw_allow_pw is None else bool(raw_allow_pw)

    initial_record: dict[str, Any] = {
        "id": vm_id,
        "name": vm_name,
        "block": block_cfg["name"],
        "block_id": block_cfg["block_id"],
        "network_id": network_id,
        "product": product_name,
        "disk_size_mb": cfg["disk_size_mb"],
        "image": cfg.get("image_name") or cfg["image_id"],
        "root_user": "root",
        "sshd_port": sshd_port,
        "ssh_keys_count": len(keys),
        "password_auth_enabled": allow_password_auth,
        "password_configured": bool(root_password),
        "stage": "waiting_started",
    }
    if safety_cfg.get("store_password_in_state") and root_password:
        initial_record["root_password"] = root_password
    store.update_vm(vm_id, initial_record)

    def _abort_interrupted(stage_note: str) -> None:
        LOG.warning("[%s] Force shutdown requested during %s; aborting provisioning cleanly.", vm_name, stage_note)
        store.update_vm(vm_id, {"stage": "interrupted"})
        notifier.send(
            f"⚠️ [eos-sniper] 收到强制停止信号，实例 {vm_name} ({vm_id}) 在 {stage_note} 阶段中止初始化，请在控制台检查。"
        )

    # 1. Wait for VM to be ready & started
    LOG.info("[%s] Waiting for VM %s to reach ready & started...", vm_name, vm_id)
    deadline = time.monotonic() + 600.0
    vm_detail: dict[str, Any] | None = None
    vm_started = False
    terminal_status: str | None = None
    poll_delay = 3.0

    while time.monotonic() < deadline:
        if _is_aborted(force_stop_event):
            _abort_interrupted("waiting_started")
            return
        res = client.get_vm(vm_id)
        if res.ok and isinstance(res.data, dict):
            poll_delay = 3.0
            vm_detail = res.data
            status = str(vm_detail.get("status") or "").strip().lower()
            power_state = str(vm_detail.get("power_state") or "").strip().lower()
            if status == "ready" and power_state == "started":
                vm_started = True
                LOG.info(
                    "[%s] VM started! private ipv4=%s ipv6=%s",
                    vm_name,
                    vm_detail.get("ipv4"),
                    vm_detail.get("ipv6"),
                )
                break
            if status in TERMINAL_VM_STATES:
                terminal_status = status
                LOG.error("[%s] VM %s entered terminal state %r; aborting provisioning.", vm_name, vm_id, status)
                break
        elif res.error_kind == "rate_limit":
            poll_delay = _next_poll_delay(res, 3.0, poll_delay)
            LOG.warning("[%s] Rate limited polling VM boot status; backing off %.1fs", vm_name, poll_delay)
        if _sleep_or_abort(poll_delay, force_stop_event):
            _abort_interrupted("waiting_started")
            return

    if not vm_started:
        stage = "vm_error" if terminal_status else "boot_timeout"
        patch: dict[str, Any] = {"stage": stage}
        if vm_detail:
            patch["private_ipv4"] = vm_detail.get("ipv4")
            patch["private_ipv6"] = vm_detail.get("ipv6")
            if terminal_status:
                patch["vm_status"] = terminal_status
        store.update_vm(vm_id, patch)
        reason_zh = (
            f"实例进入异常状态 ({terminal_status})"
            if terminal_status
            else "等待实例启动超时 (600s)"
        )
        LOG.error("[%s] Provisioning aborted (%s); skipping IP allocation and SSH setup.", vm_name, stage)
        notifier.send(
            f"⚠️ [eos-sniper] 实例 {vm_name} ({vm_id}) {reason_zh}，已跳过公网 IP 分配与 SSH 配置，请前往控制台检查。\n"
            f"规格: {product_name} | 区域: {block_cfg['name']}"
        )
        return

    store.update_vm(
        vm_id,
        {
            "private_ipv4": vm_detail.get("ipv4") if vm_detail else None,
            "private_ipv6": vm_detail.get("ipv6") if vm_detail else None,
            "stage": "attaching_ips",
        },
    )

    if _is_aborted(force_stop_event):
        _abort_interrupted("attaching_ips")
        return

    # 2. Attach dedicated public IPv4 / IPv6
    pub_v4: str | None = None
    pub_v6: str | None = None
    pending_ip_ids: list[str] = []
    if net_cfg.get("attach_ipv4", True):
        pub_v4 = attach_dedicated_ip(
            client,
            vm_id,
            vm_name,
            network_id,
            4,
            stop_event,
            force_stop_event=force_stop_event,
            pending_ip_ids=pending_ip_ids,
        )
    if net_cfg.get("attach_ipv6", True) and not _is_aborted(force_stop_event):
        pub_v6 = attach_dedicated_ip(
            client,
            vm_id,
            vm_name,
            network_id,
            6,
            stop_event,
            force_stop_event=force_stop_event,
            pending_ip_ids=pending_ip_ids,
        )

    ip_patch: dict[str, Any] = {
        "public_ipv4": pub_v4,
        "public_ipv6": pub_v6,
        "stage": "waiting_agent" if ssh_cfg.get("configure_ssh", True) else "ready",
    }
    if pending_ip_ids:
        ip_patch["pending_ip_ids"] = pending_ip_ids
    store.update_vm(vm_id, ip_patch)

    if _is_aborted(force_stop_event):
        _abort_interrupted("attaching_ips")
        return

    ssh_ok = False
    configure_ssh = bool(ssh_cfg.get("configure_ssh", True))
    ssh_status_label = "已跳过 (configure_ssh=false)"

    if configure_ssh:
        # Guard against locking out root when SSH key loading failed and password auth is disabled
        if not keys and not allow_password_auth:
            LOG.error(
                "[%s] Refusing to harden SSH: 0 valid SSH keys loaded (errors=%d) and allow_password_auth=false.",
                vm_name,
                len(key_errors),
            )
            store.update_vm(vm_id, {"stage": "ssh_skipped_lockout_guard", "ssh_ready": False})
            ssh_status_label = "已跳过(无有效公钥且禁用密码登录，避免锁死)"
        else:
            # 3. Wait for guest agent
            LOG.info("[%s] Waiting for VM guest agent_ready == true...", vm_name)
            agent_ready = False
            agent_terminal_status: str | None = None
            deadline = time.monotonic() + 600.0
            poll_delay = 3.0
            while time.monotonic() < deadline:
                if _is_aborted(force_stop_event):
                    _abort_interrupted("waiting_agent")
                    return
                res = client.get_vm(vm_id)
                if res.ok and isinstance(res.data, dict):
                    poll_delay = 3.0
                    if res.data.get("agent_ready") is True:
                        agent_ready = True
                        LOG.info("[%s] Guest agent is ready!", vm_name)
                        break
                    st = str(res.data.get("status") or "").strip().lower()
                    if st in TERMINAL_VM_STATES:
                        agent_terminal_status = st
                        LOG.error("[%s] VM %s entered terminal state %r while waiting for agent.", vm_name, vm_id, st)
                        break
                elif res.error_kind == "rate_limit":
                    poll_delay = _next_poll_delay(res, 3.0, poll_delay)
                    LOG.warning("[%s] Rate limited polling guest agent; backing off %.1fs", vm_name, poll_delay)
                if _sleep_or_abort(poll_delay, force_stop_event):
                    _abort_interrupted("waiting_agent")
                    return

            if not agent_ready:
                if agent_terminal_status:
                    LOG.error("[%s] VM failed (%s) before guest agent became ready", vm_name, agent_terminal_status)
                    store.update_vm(vm_id, {"stage": "vm_error", "ssh_ready": False})
                    ssh_status_label = f"实例异常({agent_terminal_status})"
                else:
                    LOG.error("[%s] Timed out waiting for guest agent; configure SSH via console", vm_name)
                    store.update_vm(vm_id, {"stage": "agent_timeout", "ssh_ready": False})
                    ssh_status_label = "Guest Agent 超时(请通过控制台配置)"
            else:
                store.update_vm(vm_id, {"stage": "configuring_ssh"})
                setup_script = build_ssh_setup_script(
                    authorized_keys=keys,
                    root_password=root_password,
                    allow_password_auth=allow_password_auth,
                    sshd_port=sshd_port,
                )
                exec_cmd = f"sh -c {shlex.quote(setup_script)}"
                exec_retry_delay = 5.0
                for attempt in range(1, 4):
                    if _is_aborted(force_stop_event):
                        _abort_interrupted("configuring_ssh")
                        return
                    LOG.info("[%s] Configuring SSH access (attempt %d/3)...", vm_name, attempt)
                    res = client.vm_exec(vm_id=vm_id, command=exec_cmd, timeout=180)
                    if res.ok:
                        ssh_ok = True
                        ssh_status_label = f"已就绪 (keys={len(keys)}, password_auth={allow_password_auth})"
                        LOG.info("[%s] SSH configured successfully!", vm_name)
                        break
                    LOG.warning("[%s] vm exec attempt %d failed (rc=%s): %s", vm_name, attempt, res.returncode, res.stderr)
                    exec_retry_delay = _next_poll_delay(res, 5.0, exec_retry_delay)
                    if attempt < 3 and _sleep_or_abort(exec_retry_delay, force_stop_event):
                        _abort_interrupted("configuring_ssh")
                        return

                if not ssh_ok:
                    ssh_status_label = "配置失败(请从控制台进)"

                store.update_vm(
                    vm_id,
                    {
                        "stage": "ready" if ssh_ok else "ssh_failed",
                        "ssh_ready": ssh_ok,
                    },
                )

    ips_ok = (not net_cfg.get("attach_ipv4", True) or bool(pub_v4)) and (
        not net_cfg.get("attach_ipv6", True) or bool(pub_v6)
    )
    all_ok = ips_ok and (ssh_ok or not configure_ssh)
    headline = "🎉 [eos-sniper] 抢机并初始化完成！" if all_ok else "⚠️ [eos-sniper] 抢机成功，但部分初始化未完成！"

    port_flag = f" -p {sshd_port}" if sshd_port != 22 else ""
    connect_target = pub_v4 or pub_v6 or "<pending-ip>"
    lines = [
        headline,
        f"名称: {vm_name}",
        f"规格: {product_name} ({cfg['disk_size_mb'] // 1000}GB / {cfg.get('image_name') or cfg['image_id']})",
        f"区域: {block_cfg['name']}",
        f"公网 IPv4: {pub_v4}",
        f"公网 IPv6: {pub_v6}",
        f"SSH: {ssh_status_label}",
        f"连接: ssh{port_flag} root@{connect_target}",
    ]
    if pending_ip_ids:
        lines.append(f"未绑定公网 IP ID: {', '.join(pending_ip_ids)} (请检查或清理)")
    if configure_ssh and notif_cfg.get("include_password", True) and root_password:
        lines.append(f"密码: {root_password}")
    elif configure_ssh and root_password:
        lines.append("密码: (已通过 include_password=false 隐藏，见本地配置)")
    elif configure_ssh and keys:
        lines.append("认证: 仅 SSH 公钥登录")

    LOG.info(
        "[eos-sniper] VM %s (%s) in %s %s! IPv4=%s IPv6=%s SSH=%s",
        vm_name,
        product_name,
        block_cfg["name"],
        "READY" if all_ok else "PARTIAL",
        pub_v4,
        pub_v6,
        "OK" if ssh_ok else ("SKIPPED" if not configure_ssh else "FAILED"),
    )
    notifier.send("\n".join(lines))
