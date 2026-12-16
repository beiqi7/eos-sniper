"""Post-creation VM provisioning: dedicated public IPs and injection-safe SSH setup."""

from __future__ import annotations

import base64
import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import atomic_write_json, load_ssh_authorized_keys
from .eosctl import EosctlClient
from .notifier import Notifier

LOG = logging.getLogger("eos-sniper")


class StateStore:
    """Thread-safe persistent store for provisioned VM records (mode 0600)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"vms": {}}

    def update_vm(self, vm_id: str, patch: dict[str, Any]) -> None:
        with self._lock:
            data = self.load()
            vms = data.setdefault("vms", {})
            rec = vms.get(vm_id, {})
            rec.update(patch)
            rec["updated_at"] = datetime.now(timezone.utc).isoformat()
            vms[vm_id] = rec
            atomic_write_json(self.path, data, mode=0o600)


def build_ssh_setup_script(
    authorized_keys: list[str],
    root_password: str,
    allow_password_auth: bool,
    sshd_port: int = 22,
) -> str:
    """
    Build a shell-injection-safe provisioning script.

    Both root password and SSH public keys are base64-encoded before interpolation,
    so special characters (quotes, $, backticks, newlines, semicolons) cannot break
    or inject shell commands.
    """
    if not (1 <= int(sshd_port) <= 65535):
        raise ValueError(f"Invalid sshd_port: {sshd_port}")

    steps: list[str] = ["set -e"]

    if root_password:
        pw_b64 = base64.b64encode(f"root:{root_password}\n".encode("utf-8")).decode("ascii")
        steps.append(f"printf '%s' '{pw_b64}' | base64 -d | chpasswd")

    if authorized_keys:
        keys_payload = "\n".join(k.strip() for k in authorized_keys if k.strip()) + "\n"
        keys_b64 = base64.b64encode(keys_payload.encode("utf-8")).decode("ascii")
        steps.append(
            "mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
            f"printf '%s' '{keys_b64}' | base64 -d >> /root/.ssh/authorized_keys && "
            "sort -u -o /root/.ssh/authorized_keys /root/.ssh/authorized_keys && "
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

    permit_root = "yes" if allow_password_auth else "prohibit-password"
    pw_auth = "yes" if allow_password_auth else "no"
    sshd_lines = [
        f"Port {int(sshd_port)}",
        f"PermitRootLogin {permit_root}",
        "PubkeyAuthentication yes",
        f"PasswordAuthentication {pw_auth}",
        "KbdInteractiveAuthentication no",
    ]
    sshd_conf_b64 = base64.b64encode(("\n".join(sshd_lines) + "\n").encode("utf-8")).decode("ascii")

    steps.append(
        "mkdir -p /etc/ssh/sshd_config.d && "
        f"printf '%s' '{sshd_conf_b64}' | base64 -d > /etc/ssh/sshd_config.d/99-eos-sniper.conf && "
        f"sed -i 's/^#*PermitRootLogin.*/PermitRootLogin {permit_root}/' /etc/ssh/sshd_config && "
        f"sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication {pw_auth}/' /etc/ssh/sshd_config && "
        f"sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config"
    )

    if int(sshd_port) != 22:
        steps.append(
            f"if grep -qE '^#?Port ' /etc/ssh/sshd_config; then "
            f"sed -i 's/^#*Port .*/Port {int(sshd_port)}/' /etc/ssh/sshd_config; "
            f"else printf '\\nPort {int(sshd_port)}\\n' >> /etc/ssh/sshd_config; fi"
        )

    steps.append(
        "if command -v systemctl >/dev/null 2>&1; then "
        "(systemctl enable ssh || systemctl enable sshd || true) && "
        "(systemctl restart ssh || systemctl restart sshd) && "
        "(systemctl is-active ssh || systemctl is-active sshd); "
        "elif command -v rc-service >/dev/null 2>&1; then "
        "rc-update add sshd default || true; rc-service sshd restart; "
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
) -> dict[str, Any] | None:
    if client.dry_run:
        return {"id": ip_id, "ip": "203.0.113.10", "status": "ready"}
    deadline = time.time() + timeout_sec
    while time.time() < deadline and not stop_event.is_set():
        res = client.get_public_ip(ip_id)
        if res.ok and isinstance(res.data, dict) and res.data.get("status") == "ready":
            return res.data
        stop_event.wait(2.0)
    return None


def attach_dedicated_ip(
    client: EosctlClient,
    vm_id: str,
    vm_name: str,
    network_id: str,
    family: int,
    stop_event: threading.Event,
) -> str | None:
    desc = f"{vm_name}-ipv{family}"

    # Reuse if an IP of this family is already attached to this VM
    if not client.dry_run:
        res = client.list_public_ips()
        if res.ok and isinstance(res.data, list):
            for ip_obj in res.data:
                if ip_obj.get("vm_id") == vm_id and ip_obj.get("ip_family") == family:
                    LOG.info("[%s] IPv%d already attached: %s", vm_name, family, ip_obj.get("ip"))
                    return ip_obj.get("ip")

    LOG.info("[%s] Creating dedicated public IPv%d in network %s...", vm_name, family, network_id)
    created = client.create_public_ip(family=family, network_id=network_id, description=desc)
    if not created.ok or not isinstance(created.data, dict) or not created.data.get("id"):
        LOG.error("[%s] Failed to create public IPv%d: %s | %s", vm_name, family, created.stderr, created.data)
        return None

    ip_id = created.data["id"]
    ready = _wait_for_public_ip_ready(client, ip_id, stop_event=stop_event)
    if not ready:
        LOG.error("[%s] Public IPv%d (%s) did not become ready in time", vm_name, family, ip_id)
        return None

    ip_addr = ready.get("ip") or created.data.get("ip")
    LOG.info("[%s] Attaching public IPv%d %s (%s) to VM %s...", vm_name, family, ip_addr, ip_id, vm_id)
    for attempt in range(1, 6):
        att = client.attach_public_ip(ip_id=ip_id, vm_id=vm_id)
        if att.ok:
            LOG.info("[%s] Attached public IPv%d: %s", vm_name, family, ip_addr)
            return ip_addr
        LOG.warning("[%s] attach-vm IPv%d attempt %d failed: %s", vm_name, family, attempt, att.stderr)
        if stop_event.wait(3.0):
            break
    return ip_addr


def provision_vm(
    client: EosctlClient,
    notifier: Notifier,
    store: StateStore,
    cfg: dict[str, Any],
    vm_info: dict[str, Any],
    block_cfg: dict[str, Any],
    product_name: str,
    stop_event: threading.Event,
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

    keys, _ = load_ssh_authorized_keys(cfg)
    root_password = ssh_cfg.get("root_password") or ""
    sshd_port = int(ssh_cfg.get("sshd_port", 22))
    allow_password_auth = bool(ssh_cfg.get("allow_password_auth", False))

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

    # 1. Wait for VM to be ready & started
    LOG.info("[%s] Waiting for VM %s to reach ready & started...", vm_name, vm_id)
    deadline = time.time() + 600
    vm_detail = None
    while time.time() < deadline:
        res = client.get_vm(vm_id)
        if res.ok and isinstance(res.data, dict):
            vm_detail = res.data
            if vm_detail.get("status") == "ready" and vm_detail.get("power_state") == "started":
                LOG.info(
                    "[%s] VM started! private ipv4=%s ipv6=%s",
                    vm_name,
                    vm_detail.get("ipv4"),
                    vm_detail.get("ipv6"),
                )
                break
        time.sleep(3.0)

    if vm_detail:
        store.update_vm(
            vm_id,
            {
                "private_ipv4": vm_detail.get("ipv4"),
                "private_ipv6": vm_detail.get("ipv6"),
                "stage": "attaching_ips",
            },
        )

    # 2. Attach dedicated public IPv4 / IPv6
    pub_v4 = None
    pub_v6 = None
    if net_cfg.get("attach_ipv4", True):
        pub_v4 = attach_dedicated_ip(client, vm_id, vm_name, network_id, 4, stop_event)
    if net_cfg.get("attach_ipv6", True):
        pub_v6 = attach_dedicated_ip(client, vm_id, vm_name, network_id, 6, stop_event)

    store.update_vm(
        vm_id,
        {
            "public_ipv4": pub_v4,
            "public_ipv6": pub_v6,
            "stage": "waiting_agent" if ssh_cfg.get("configure_ssh", True) else "ready",
        },
    )

    ssh_ok = False
    ssh_status_label = "已跳过 (configure_ssh=false)"

    if ssh_cfg.get("configure_ssh", True):
        # 3. Wait for guest agent
        LOG.info("[%s] Waiting for VM guest agent_ready == true...", vm_name)
        agent_ready = False
        deadline = time.time() + 600
        while time.time() < deadline:
            res = client.get_vm(vm_id)
            if res.ok and isinstance(res.data, dict) and res.data.get("agent_ready") is True:
                agent_ready = True
                LOG.info("[%s] Guest agent is ready!", vm_name)
                break
            time.sleep(3.0)

        if not agent_ready:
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
            exec_cmd = f"bash -c {json.dumps(setup_script)}"
            for attempt in range(1, 4):
                LOG.info("[%s] Configuring SSH access (attempt %d/3)...", vm_name, attempt)
                res = client.vm_exec(vm_id=vm_id, command=exec_cmd, timeout=180)
                if res.ok:
                    ssh_ok = True
                    ssh_status_label = f"已就绪 (keys={len(keys)}, password_auth={allow_password_auth})"
                    LOG.info("[%s] SSH configured successfully!", vm_name)
                    break
                LOG.warning("[%s] vm exec attempt %d failed (rc=%s): %s", vm_name, attempt, res.returncode, res.stderr)
                time.sleep(5.0)

            if not ssh_ok:
                ssh_status_label = "配置失败(请从控制台进)"

            store.update_vm(
                vm_id,
                {
                    "stage": "ready" if ssh_ok else "ssh_failed",
                    "ssh_ready": ssh_ok,
                },
            )

    port_flag = f" -p {sshd_port}" if sshd_port != 22 else ""
    connect_target = pub_v4 or pub_v6 or "<pending-ip>"
    lines = [
        "🎉 [eos-sniper] 抢机并初始化完成！",
        f"名称: {vm_name}",
        f"规格: {product_name} ({cfg['disk_size_mb'] // 1000}GB / {cfg.get('image_name') or cfg['image_id']})",
        f"区域: {block_cfg['name']}",
        f"公网 IPv4: {pub_v4}",
        f"公网 IPv6: {pub_v6}",
        f"SSH: {ssh_status_label}",
        f"连接: ssh{port_flag} root@{connect_target}",
    ]
    if notif_cfg.get("include_password", True) and root_password:
        lines.append(f"密码: {root_password}")
    elif root_password:
        lines.append("密码: (已通过 include_password=false 隐藏，见本地配置)")
    elif keys:
        lines.append("认证: 仅 SSH 公钥登录")

    LOG.info(
        "[eos-sniper] VM %s (%s) in %s READY! IPv4=%s IPv6=%s SSH=%s",
        vm_name,
        product_name,
        block_cfg["name"],
        pub_v4,
        pub_v6,
        "OK" if ssh_ok else ("SKIPPED" if not ssh_cfg.get("configure_ssh", True) else "FAILED"),
    )
    notifier.send("\n".join(lines))
