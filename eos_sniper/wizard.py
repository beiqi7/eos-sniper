"""Interactive init wizard, live resource discovery, and configuration validator."""

from __future__ import annotations

import getpass
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

from .config import (
    RuntimePaths,
    atomic_write_json,
    collect_secrets,
    enforce_safety_bounds,
    is_placeholder,
    load_config,
    normalize_config,
    redact_text,
    validate_config,
)
from .eosctl import EosctlClient

VM_NAME_PREFIX_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$")


def _safe_str(val: Any, default: str = "?") -> str:
    if val is None:
        return default
    s = str(val).strip()
    return s if s else default


def _env_secrets() -> list[str]:
    return [
        v
        for v in (
            os.environ.get("EOS_CLIENT_SECRET", ""),
            os.environ.get("EOS_SNIPER_ROOT_PASSWORD", ""),
            os.environ.get("EOS_SNIPER_TELEGRAM_BOT_TOKEN", ""),
            os.environ.get("EOS_SNIPER_WEBHOOK_URL", ""),
        )
        if v
    ]


def _copy_file_secure(src: Path, dst: Path, mode: int = 0o600) -> None:
    """Copy a template file directly with restrictive permissions (no 0644 TOCTOU window)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(dst), flags, mode)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        fh = os.fdopen(fd, "wb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _prompt(text: str, default: str = "") -> str:
    suffix = f" [{default}]" if default != "" else ""
    try:
        val = input(f"{text}{suffix}: ").strip()
    except EOFError:
        return default
    return val if val != "" else default


def _prompt_secret(text: str) -> str:
    try:
        return getpass.getpass(text).strip()
    except EOFError:
        return ""


def _prompt_bool(text: str, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        try:
            val = input(f"{text} ({hint}): ").strip().lower()
        except EOFError:
            return default
        if not val:
            return default
        if val in ("y", "yes", "1", "true"):
            return True
        if val in ("n", "no", "0", "false"):
            return False
        print("  Please enter 'y' or 'n'.")


def _prompt_int(
    text: str,
    default: int,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    while True:
        try:
            raw = input(f"{text} [{default}]: ").strip()
        except EOFError:
            return default
        if not raw:
            return default
        try:
            val = int(raw)
        except ValueError:
            print(f"  Invalid integer: {raw!r}. Please try again.")
            continue
        if min_val is not None and val < min_val:
            print(f"  Value must be >= {min_val}.")
            continue
        if max_val is not None and val > max_val:
            print(f"  Value must be <= {max_val}.")
            continue
        return val


def _prompt_float(
    text: str,
    default: float,
    min_val: float | None = None,
    max_val: float | None = None,
) -> float:
    while True:
        try:
            raw = input(f"{text} [{default}]: ").strip()
        except EOFError:
            return default
        if not raw:
            return default
        try:
            val = float(raw)
        except ValueError:
            print(f"  Invalid number: {raw!r}. Please try again.")
            continue
        if not math.isfinite(val):
            print("  Value must be a finite number.")
            continue
        if min_val is not None and val < min_val:
            print(f"  Value must be >= {min_val}.")
            continue
        if max_val is not None and val > max_val:
            print(f"  Value must be <= {max_val}.")
            continue
        return val


def _prompt_choice(text: str, choices: tuple[str, ...], default: str) -> str:
    allowed = {c.lower() for c in choices}
    while True:
        try:
            raw = input(f"{text} [{default}]: ").strip().lower()
        except EOFError:
            return default
        if not raw:
            return default
        if raw in allowed:
            return raw
        print(f"  Invalid choice {raw!r}; expected one of: {', '.join(choices)}.")


def _prompt_pattern(text: str, default: str, pattern: re.Pattern[str], hint: str) -> str:
    while True:
        try:
            raw = input(f"{text} [{default}]: ").strip()
        except EOFError:
            return default
        if not raw:
            return default
        if pattern.match(raw):
            return raw
        print(f"  Invalid value {raw!r} ({hint}).")


def _parse_indices(raw: str, max_idx: int) -> list[int]:
    if max_idx <= 0:
        return []
    if raw.strip().lower() == "all":
        return list(range(1, max_idx + 1))
    out: list[int] = []
    for part in raw.replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            idx = int(part)
        except ValueError:
            continue
        if 1 <= idx <= max_idx and idx not in out:
            out.append(idx)
    return out


def _format_cli_prefix(paths: RuntimePaths) -> str:
    cwd = Path.cwd().resolve()
    parts = ["python3 sniper.py"]
    if paths.workdir != cwd:
        parts.append(f"--workdir {paths.workdir}")
    if paths.config_path != paths.workdir / "config.json":
        parts.append(f"--config {paths.config_path}")
    return " ".join(parts)


def run_discover(client: EosctlClient, as_json: bool = False) -> int:
    """Read-only inspection of EOS Cloud blocks, networks, active products, images, and VMs."""
    secrets = _env_secrets()
    if not client.binary_path():
        print(f"ERROR: eosctl binary not found ({client.binary}). Install eosctl first.", file=sys.stderr)
        return 1

    blocks_res = client.list_blocks()
    if not blocks_res.ok or not isinstance(blocks_res.data, list):
        err = redact_text(blocks_res.stderr, secrets)
        print(f"ERROR: Failed to list blocks ({blocks_res.error_kind}): {err}", file=sys.stderr)
        print("Hint: configure credentials.env or run `eosctl login`.", file=sys.stderr)
        return 1

    nets_res = client.list_networks()
    prods_res = client.list_products()
    imgs_res = client.list_images()
    vms_res = client.list_vms()

    for label, res in (
        ("networks", nets_res),
        ("products", prods_res),
        ("images", imgs_res),
        ("VMs", vms_res),
    ):
        if not res.ok or not isinstance(res.data, list):
            err = redact_text(res.stderr or str(res.error_kind or "error"), secrets)
            print(f"WARN: Failed to list {label} ({res.error_kind}): {err}", file=sys.stderr)

    blocks = [b for b in blocks_res.data if isinstance(b, dict)]
    nets = [n for n in (nets_res.data if (nets_res.ok and isinstance(nets_res.data, list)) else []) if isinstance(n, dict)]
    prods = [
        p
        for p in (prods_res.data if (prods_res.ok and isinstance(prods_res.data, list)) else [])
        if isinstance(p, dict) and p.get("active")
    ]
    imgs = [
        i
        for i in (imgs_res.data if (imgs_res.ok and isinstance(imgs_res.data, list)) else [])
        if isinstance(i, dict) and i.get("active", True)
    ]
    vms = [v for v in (vms_res.data if (vms_res.ok and isinstance(vms_res.data, list)) else []) if isinstance(v, dict)]

    if as_json:
        print(
            json.dumps(
                {
                    "blocks": blocks,
                    "networks": nets,
                    "active_products": prods,
                    "active_images": imgs,
                    "vms": vms,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    print("=== Blocks ===")
    if not blocks:
        print("  (none)")
    for b in blocks:
        acts = b.get("_actions") or []
        state = "OPEN" if "vms:_create" in acts else "closed"
        print(
            f"  {_safe_str(b.get('name')):<16} arch={_safe_str(b.get('architecture')):<8} "
            f"vms:_create={state:<6} id={_safe_str(b.get('id'))}"
        )

    print("\n=== Networks ===")
    if not nets:
        print("  (none)")
    for n in nets:
        acls = ",".join(str(a) for a in (n.get("acl_ids") or []) if a)
        print(
            f"  {_safe_str(n.get('name')):<20} status={_safe_str(n.get('status')):<8} "
            f"block={_safe_str(n.get('block_id'))} id={_safe_str(n.get('id'))} acls={acls}"
        )

    print("\n=== Active VM Products ===")
    if not prods:
        print("  (none)")
    prods_sorted = sorted(
        prods,
        key=lambda p: (p.get("ram_size") or 0, p.get("cpu_count") or 0, _safe_str(p.get("name"), "")),
    )
    for p in prods_sorted:
        ram_gb = (p.get("ram_size") or 0) / 1024.0
        print(
            f"  {_safe_str(p.get('name')):<12} {_safe_str(p.get('cpu_count'))} vCPU / {ram_gb:5.1f} GiB  "
            f"arch={_safe_str(p.get('architecture')):<6} id={_safe_str(p.get('id'))}"
        )

    print("\n=== Active VM Images ===")
    if not imgs:
        print("  (none)")
    for img in sorted(imgs, key=lambda x: _safe_str(x.get("name"), "")):
        print(
            f"  {_safe_str(img.get('name')):<28} arch={_safe_str(img.get('architecture')):<6} "
            f"id={_safe_str(img.get('id'))}"
        )

    print(f"\n=== Existing VMs ({len(vms)}) ===")
    if not vms:
        print("  (none)")
    for v in vms:
        print(
            f"  {_safe_str(v.get('name')):<18} status={_safe_str(v.get('status'))}/{_safe_str(v.get('power_state')):<8} "
            f"block={_safe_str(v.get('block_id'))} id={_safe_str(v.get('id'))}"
        )
    return 0


def run_init_wizard(
    paths: RuntimePaths,
    client: EosctlClient,
    force: bool = False,
    from_example: bool = False,
) -> int:
    """Create config.json (0600) either from example templates or via live interactive wizard."""
    try:
        return _run_init_wizard_inner(paths=paths, client=client, force=force, from_example=from_example)
    except KeyboardInterrupt:
        print("\nAborted.")
        return 130


def _run_init_wizard_inner(
    paths: RuntimePaths,
    client: EosctlClient,
    force: bool = False,
    from_example: bool = False,
) -> int:
    secrets = _env_secrets()
    paths.workdir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parent.parent
    cli_prefix = _format_cli_prefix(paths)

    if paths.config_path.exists() and not force:
        if not _prompt_bool(f"{paths.config_path} already exists. Overwrite?", False):
            print("Aborted.")
            return 0

    if from_example:
        src_cfg = repo_root / "config.example.json"
        if not src_cfg.exists():
            print(f"ERROR: template not found: {src_cfg}", file=sys.stderr)
            return 1
        try:
            _copy_file_secure(src_cfg, paths.config_path, mode=0o600)
            src_env = repo_root / "credentials.example.env"
            if src_env.exists() and not paths.env_path.exists():
                _copy_file_secure(src_env, paths.env_path, mode=0o600)
        except OSError as exc:
            print(f"ERROR: Failed to copy template files: {exc}", file=sys.stderr)
            return 1
        print(f"Created {paths.config_path} (mode 0600).")
        if paths.env_path.exists():
            print(f"Credentials template ready at {paths.env_path} (mode 0600).")
        print(f"Edit the files and run `{cli_prefix} validate --online`.")
        return 0

    print("=== eos-sniper Interactive Setup Wizard ===")
    if not paths.env_path.exists():
        src_env = repo_root / "credentials.example.env"
        if src_env.exists():
            try:
                _copy_file_secure(src_env, paths.env_path, mode=0o600)
                print(f"Created {paths.env_path} (0600). Fill EOS_CLIENT_ID / EOS_CLIENT_SECRET or run `eosctl login`.")
            except OSError as exc:
                print(f"WARN: Could not create {paths.env_path}: {exc}", file=sys.stderr)

    if not client.binary_path():
        print(f"ERROR: `{client.binary}` not found in PATH. Install eosctl or re-run with `--from-example`.", file=sys.stderr)
        return 1

    print("\nFetching live resources from EOS Cloud...")
    blocks_res = client.list_blocks()
    if not blocks_res.ok or not isinstance(blocks_res.data, list):
        err = redact_text(blocks_res.stderr, secrets)
        print(f"ERROR: Could not query EOS API ({blocks_res.error_kind}): {err}", file=sys.stderr)
        print("Please configure credentials.env (or run `eosctl login`) and try again, or use `--from-example`.", file=sys.stderr)
        return 1

    nets_res = client.list_networks()
    if not nets_res.ok or not isinstance(nets_res.data, list):
        err = redact_text(nets_res.stderr, secrets)
        print(f"ERROR: Failed to list EOS networks ({nets_res.error_kind}): {err}", file=sys.stderr)
        return 1

    prods_res = client.list_products()
    if not prods_res.ok or not isinstance(prods_res.data, list):
        err = redact_text(prods_res.stderr, secrets)
        print(f"ERROR: Failed to list EOS VM products ({prods_res.error_kind}): {err}", file=sys.stderr)
        return 1

    imgs_res = client.list_images()
    if not imgs_res.ok or not isinstance(imgs_res.data, list):
        err = redact_text(imgs_res.stderr, secrets)
        print(f"ERROR: Failed to list EOS VM images ({imgs_res.error_kind}): {err}", file=sys.stderr)
        return 1

    blocks = [b for b in blocks_res.data if isinstance(b, dict) and b.get("id")]
    nets = [n for n in nets_res.data if isinstance(n, dict) and n.get("id")]
    prods = sorted(
        [p for p in prods_res.data if isinstance(p, dict) and p.get("id") and p.get("active")],
        key=lambda p: (-(p.get("ram_size") or 0), -(p.get("cpu_count") or 0), _safe_str(p.get("name"), "")),
    )
    imgs = sorted(
        [i for i in imgs_res.data if isinstance(i, dict) and i.get("id") and i.get("active", True)],
        key=lambda x: _safe_str(x.get("name"), ""),
    )

    if not blocks:
        print("ERROR: EOS Cloud returned no blocks for this account; cannot generate config.", file=sys.stderr)
        return 1
    if not prods:
        print("ERROR: EOS Cloud returned no active VM products; cannot generate config.", file=sys.stderr)
        return 1
    if not imgs:
        print("ERROR: EOS Cloud returned no active VM images; cannot generate config.", file=sys.stderr)
        return 1

    # 1. Select blocks (prefer 'ready' network when a block has multiple networks)
    print("\nAvailable Blocks:")
    net_by_block: dict[str, dict[str, Any]] = {}
    for n in nets:
        bid = n.get("block_id")
        if not bid:
            continue
        existing = net_by_block.get(bid)
        if existing is None or (n.get("status") == "ready" and existing.get("status") != "ready"):
            net_by_block[bid] = n

    for idx, b in enumerate(blocks, 1):
        net = net_by_block.get(b["id"])
        net_info = f"net={_safe_str(net.get('name'))}" if net else "no network yet"
        open_flag = "OPEN" if "vms:_create" in (b.get("_actions") or []) else "closed"
        print(
            f"  [{idx}] {_safe_str(b.get('name')):<16} arch={_safe_str(b.get('architecture')):<6} "
            f"status={open_flag:<6} ({net_info})"
        )
    sel_blocks_raw = _prompt("Select block numbers (comma-separated or 'all')", "all")
    sel_block_idxs = _parse_indices(sel_blocks_raw, len(blocks)) or list(range(1, len(blocks) + 1))

    selected_blocks: list[dict[str, Any]] = []
    selected_archs: list[str] = []
    missing_net = False
    for idx in sel_block_idxs:
        b = blocks[idx - 1]
        net = net_by_block.get(b["id"])
        if not net:
            missing_net = True
        acl_ids = (net.get("acl_ids") or []) if net else []
        arch = str(b.get("architecture") or "").strip().lower()
        if arch and arch not in selected_archs:
            selected_archs.append(arch)
        selected_blocks.append(
            {
                "name": _safe_str(b.get("name"), str(b["id"])),
                "block_id": str(b["id"]),
                "network_id": str(net["id"]) if net else "",
                "acl_id": str(acl_ids[0]) if acl_ids else "",
            }
        )
    allowed_architectures = selected_archs or ["amd64"]

    # 2. Select products (ordered priority)
    print("\nActive VM Products:")
    for idx, p in enumerate(prods, 1):
        ram_gb = (p.get("ram_size") or 0) / 1024.0
        print(
            f"  [{idx}] {_safe_str(p.get('name')):<12} {_safe_str(p.get('cpu_count'))} vCPU / {ram_gb:5.1f} GiB  "
            f"arch={_safe_str(p.get('architecture'))}"
        )
    sel_prods_raw = _prompt("Select product numbers in priority order (e.g. 1,2)", "1")
    sel_prod_idxs = _parse_indices(sel_prods_raw, len(prods)) or [1]
    selected_products = [
        {
            "name": _safe_str(prods[i - 1].get("name"), str(prods[i - 1]["id"])),
            "id": str(prods[i - 1]["id"]),
            "ram_gb": round((prods[i - 1].get("ram_size") or 0) / 1024.0, 2),
        }
        for i in sel_prod_idxs
    ]

    # 3. Select image
    print("\nActive VM Images:")
    default_img_idx = 1
    for idx, img in enumerate(imgs, 1):
        img_name = _safe_str(img.get("name"), str(img["id"]))
        if "debian 13" in img_name.lower():
            default_img_idx = idx
        print(f"  [{idx}] {img_name} (arch={_safe_str(img.get('architecture'))})")
    sel_img_idx = (_parse_indices(_prompt("Select image number", str(default_img_idx)), len(imgs)) or [default_img_idx])[0]
    chosen_img = imgs[sel_img_idx - 1]

    # 4. Sizing & count controls
    disk_size_mb = _prompt_int("Disk size in MB (>= 10000)", 100000, min_val=10000)
    target_count = _prompt_int("Target VM count (>= 1)", 1, min_val=1)
    vm_name_prefix = _prompt_pattern(
        "VM name prefix",
        "eos-vm",
        VM_NAME_PREFIX_RE,
        "must start with letter/digit and contain only letters, digits, hyphens (max 41 chars)",
    )

    # 5. SSH security settings
    print("\nSSH Access Configuration (recommended: SSH public key only):")
    detected_key = ""
    for cand in (Path.home() / ".ssh" / "id_ed25519.pub", Path.home() / ".ssh" / "id_rsa.pub"):
        if cand.exists():
            detected_key = str(cand)
            break

    key_file = ""
    if detected_key:
        if _prompt_bool(f"Use detected SSH public key ({detected_key})?", True):
            key_file = detected_key
        else:
            key_file = _prompt("Custom SSH public key file path (leave empty or 'none' to skip)", "")
    else:
        key_file = _prompt("SSH public key file path (leave empty or 'none' to skip)", "")

    if key_file.lower() in ("none", "-"):
        key_file = ""
    if key_file and not Path(key_file).expanduser().exists():
        print(f"  WARN: SSH public key file does not exist yet: {key_file}")

    configure_ssh = True
    allow_pw = _prompt_bool("Enable root password SSH login?", not bool(key_file))
    root_password = ""

    if not key_file and not allow_pw:
        print("  WARN: No SSH key and password login disabled would lock you out of SSH on new VMs.")
        if _prompt_bool("Enable root password SSH login instead? (No = disable automatic SSH setup)", True):
            allow_pw = True
        else:
            configure_ssh = False

    if configure_ssh and allow_pw:
        root_password = _prompt_secret(
            "Root password (leave empty to supply via EOS_SNIPER_ROOT_PASSWORD env): "
        )
        if any(ch in root_password for ch in ("\n", "\r", "\x00")):
            print("  WARN: Control characters are not allowed in root password; clearing password.")
            root_password = ""

    # 6. Control policies
    poll_interval = _prompt_float("Poll interval seconds (>= 1.5)", 3.0, min_val=1.5)
    auto_discover = _prompt_bool("Auto-discover newly added blocks?", False)
    auto_net = _prompt_bool("Auto-create network if missing in a block?", missing_net)
    if missing_net and not auto_net:
        print(
            "  WARN: One or more selected blocks have no network and auto_bootstrap_network=false; "
            "create a network or enable auto_bootstrap_network before running."
        )
    acl_policy = _prompt_choice(
        "ACL policy for auto-bootstrapped networks (none / ssh_only / allow_all)",
        ("none", "ssh_only", "allow_all"),
        "ssh_only",
    )
    tg_token = _prompt_secret(
        "Telegram bot token (optional, leave empty to skip or use EOS_SNIPER_TELEGRAM_BOT_TOKEN): "
    )
    tg_chat = _prompt("Telegram chat ID (optional)", "") if tg_token else ""

    cfg = normalize_config(
        {
            "target_count": target_count,
            "count_mode": "total",
            "max_new_vms_per_run": target_count,
            "vm_name_prefix": vm_name_prefix,
            "disk_size_mb": disk_size_mb,
            "image_id": str(chosen_img["id"]),
            "image_name": _safe_str(chosen_img.get("name"), str(chosen_img["id"])),
            "products": selected_products,
            "blocks": selected_blocks,
            "filters": {
                "allowed_architectures": allowed_architectures,
                "include_blocks": [],
                "exclude_blocks": [],
            },
            "bootstrap": {
                "auto_discover_blocks": auto_discover,
                "auto_bootstrap_network": auto_net,
                "acl_policy": acl_policy,
            },
            "rate_limit": {
                "poll_interval_sec": poll_interval,
                "jitter_ratio": 0.15,
                "direct_probe_interval_sec": 0.0,
                "max_backoff_sec": 60.0,
                "create_cooldown_sec": 1.5,
                "max_create_attempts_per_cycle": 3,
                "product_unavailable_cooldown_sec": 1800.0,
            },
            "safety": {
                "stop_on_quota_exhausted": True,
                "stop_on_auth_error": True,
                "auth_error_threshold": 3,
                "max_runtime_sec": 0,
                "store_password_in_state": False,
            },
            "network": {
                "attach_ipv4": True,
                "attach_ipv6": True,
            },
            "ssh": {
                "configure_ssh": configure_ssh,
                "authorized_keys": [],
                "authorized_keys_file": key_file,
                "root_password": root_password,
                "allow_password_auth": allow_pw,
                "sshd_port": 22,
            },
            "notifications": {
                "webhook_url": "",
                "telegram_bot_token": tg_token,
                "telegram_chat_id": tg_chat,
                "include_password": True,
                "notify_on_start": False,
                "notify_on_stop": True,
            },
        }
    )
    bounds_warnings = enforce_safety_bounds(cfg)
    atomic_write_json(paths.config_path, cfg, mode=0o600)
    print(f"\nSaved {paths.config_path} (mode 0600).")
    for w in bounds_warnings:
        print(f"  WARN: {w}")
    print("Next steps:")
    print(f"  1. {cli_prefix} validate --online")
    print(f"  2. {cli_prefix} run --dry-run --once")
    print(f"  3. {cli_prefix} run   (or `sudo {cli_prefix} install-service --enable --start`)")
    return 0


def _fix_permissions(paths: RuntimePaths, warnings: list[str]) -> None:
    for p in (paths.config_path, paths.env_path, paths.provisioned_path, paths.log_path):
        if p.exists() and not p.is_symlink():
            try:
                os.chmod(p, 0o600)
                print(f"Fixed permissions to 0600: {p}")
            except OSError as exc:
                warnings.append(f"Failed to chmod 0600 on {p}: {exc}")

    if paths.eosctl_config_dir.exists() and not paths.eosctl_config_dir.is_symlink():
        try:
            os.chmod(paths.eosctl_config_dir, 0o700)
            print(f"Fixed permissions to 0700: {paths.eosctl_config_dir}")
        except OSError as exc:
            warnings.append(f"Failed to chmod 0700 on {paths.eosctl_config_dir}: {exc}")

        try:
            for root, dirs, files in os.walk(paths.eosctl_config_dir, followlinks=False):
                root_p = Path(root)
                for dname in dirs:
                    dp = root_p / dname
                    if not dp.is_symlink():
                        try:
                            os.chmod(dp, 0o700)
                        except OSError as exc:
                            warnings.append(f"Failed to chmod 0700 on {dp}: {exc}")
                for fname in files:
                    fp = root_p / fname
                    if not fp.is_symlink():
                        try:
                            os.chmod(fp, 0o600)
                        except OSError as exc:
                            warnings.append(f"Failed to chmod 0600 on {fp}: {exc}")
        except OSError as exc:
            warnings.append(f"Failed scanning {paths.eosctl_config_dir} for permission fix: {exc}")


def _block_passes_filters(
    block_name: str,
    block_id: str,
    block_arch: str | None,
    filters: dict[str, Any],
) -> bool:
    inc = filters.get("include_blocks") or []
    exc = filters.get("exclude_blocks") or []
    allowed_archs = filters.get("allowed_architectures") or []
    if inc and block_name not in inc and block_id not in inc:
        return False
    if exc and (block_name in exc or block_id in exc):
        return False
    if allowed_archs and block_arch:
        if block_arch.strip().lower() not in allowed_archs:
            return False
    return True


def run_validate(
    paths: RuntimePaths,
    client: EosctlClient | None = None,
    online: bool = False,
    fix_perms: bool = False,
) -> int:
    """Validate configuration, security hygiene, eosctl availability, and optional online IDs."""
    pre_warnings: list[str] = []
    if fix_perms:
        _fix_permissions(paths, pre_warnings)

    try:
        cfg, clamp_warnings = load_config(paths)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}")
        return 1
    except Exception as exc:
        print(f"ERROR: Failed to parse {paths.config_path}: {exc}")
        return 1

    if client is None:
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)

    errors, warnings = validate_config(cfg, paths=paths)
    warnings = pre_warnings + clamp_warnings + warnings
    secrets = collect_secrets(cfg)

    # Check if include_blocks / exclude_blocks filter out every configured block
    filters = cfg.get("filters") or {}
    valid_cfg_blocks = [b for b in (cfg.get("blocks") or []) if isinstance(b, dict) and b.get("block_id")]
    if valid_cfg_blocks and not (cfg.get("bootstrap") or {}).get("auto_discover_blocks"):
        if not any(
            _block_passes_filters(str(b.get("name") or ""), str(b["block_id"]), None, filters)
            for b in valid_cfg_blocks
        ):
            errors.append(
                "filters.include_blocks/exclude_blocks exclude all configured blocks and auto_discover_blocks is false."
            )

    # Check eosctl binary
    bin_path = client.binary_path()
    if not bin_path:
        warnings.append(f"eosctl binary not found in PATH ({client.binary})")
    else:
        ver = client.version()
        ver_str = ver.stdout.replace("\n", ", ") if ver.ok else "unknown"
        print(f"OK   eosctl: {bin_path} ({ver_str})")

    # Optional online verification
    if online:
        if not bin_path:
            errors.append("Cannot run --online check because eosctl is not installed.")
        else:
            all_online_calls_ok = True
            b_res = client.list_blocks()
            if not b_res.ok or not isinstance(b_res.data, list):
                all_online_calls_ok = False
                err = redact_text(b_res.stderr, secrets)
                errors.append(f"Online auth/API check failed ({b_res.error_kind}): {err}")
            else:
                live_blocks = {b["id"]: b for b in b_res.data if isinstance(b, dict) and b.get("id")}
                matched_block_ids: list[str] = []
                eligible_blocks = 0
                for bcfg in valid_cfg_blocks:
                    bid = str(bcfg["block_id"])
                    lb = live_blocks.get(bid)
                    if not lb:
                        errors.append(f"Configured block_id not found in EOS Cloud: {bid} ({bcfg.get('name')})")
                    else:
                        matched_block_ids.append(bid)
                        if _block_passes_filters(
                            str(bcfg.get("name") or lb.get("name") or ""),
                            bid,
                            lb.get("architecture"),
                            filters,
                        ):
                            eligible_blocks += 1

                if (
                    matched_block_ids
                    and eligible_blocks == 0
                    and not (cfg.get("bootstrap") or {}).get("auto_discover_blocks")
                ):
                    errors.append(
                        "Configured blocks are all filtered out by filters.allowed_architectures / include_blocks / exclude_blocks."
                    )

                n_res = client.list_networks()
                if not n_res.ok or not isinstance(n_res.data, list):
                    all_online_calls_ok = False
                    err = redact_text(n_res.stderr, secrets)
                    errors.append(f"Online network verification failed ({n_res.error_kind}): {err}")
                else:
                    live_nets = {n["id"]: n for n in n_res.data if isinstance(n, dict) and n.get("id")}
                    for bcfg in valid_cfg_blocks:
                        nid = str(bcfg.get("network_id") or "").strip()
                        if not nid or is_placeholder(nid):
                            continue
                        net_obj = live_nets.get(nid)
                        if not net_obj:
                            errors.append(f"Configured network_id not found: {nid} (block {bcfg.get('name')})")
                        else:
                            if net_obj.get("block_id") and net_obj.get("block_id") != bcfg["block_id"]:
                                errors.append(
                                    f"Configured network_id {nid} belongs to block {net_obj.get('block_id')}, "
                                    f"not configured block {bcfg['block_id']} ({bcfg.get('name')})"
                                )
                            net_status = net_obj.get("status")
                            if net_status and net_status != "ready":
                                warnings.append(
                                    f"Configured network {nid} (block {bcfg.get('name')}) status is {net_status!r} (expected 'ready')."
                                )
                            acl_id = str(bcfg.get("acl_id") or "").strip()
                            if acl_id and not is_placeholder(acl_id) and acl_id not in [
                                str(a) for a in (net_obj.get("acl_ids") or [])
                            ]:
                                warnings.append(
                                    f"Configured acl_id {acl_id} is not attached to network {nid} (block {bcfg.get('name')})."
                                )

                p_res = client.list_products()
                if not p_res.ok or not isinstance(p_res.data, list):
                    all_online_calls_ok = False
                    err = redact_text(p_res.stderr, secrets)
                    errors.append(f"Online product verification failed ({p_res.error_kind}): {err}")
                else:
                    live_prods = {p["id"]: p for p in p_res.data if isinstance(p, dict) and p.get("id")}
                    for pcfg in cfg.get("products") or []:
                        if not isinstance(pcfg, dict):
                            continue
                        pid = str(pcfg.get("id") or "").strip()
                        if not pid:
                            continue
                        lp = live_prods.get(pid)
                        if not lp:
                            errors.append(f"Configured product_id not found: {pid} ({pcfg.get('name')})")
                        elif not lp.get("active"):
                            warnings.append(f"Configured product {pcfg.get('name')} ({pid}) is currently inactive!")
                        else:
                            prod_blocks = [str(x) for x in (lp.get("block_ids") or []) if x]
                            if prod_blocks and matched_block_ids and not any(bid in prod_blocks for bid in matched_block_ids):
                                warnings.append(
                                    f"Configured product {pcfg.get('name')} ({pid}) is not listed as available in any configured block."
                                )

                i_res = client.list_images()
                if not i_res.ok or not isinstance(i_res.data, list):
                    all_online_calls_ok = False
                    err = redact_text(i_res.stderr, secrets)
                    errors.append(f"Online image verification failed ({i_res.error_kind}): {err}")
                else:
                    live_imgs = {i["id"]: i for i in i_res.data if isinstance(i, dict) and i.get("id")}
                    img_id = str(cfg.get("image_id") or "").strip()
                    if img_id:
                        li = live_imgs.get(img_id)
                        if not li:
                            errors.append(f"Configured image_id not found: {img_id}")
                        elif li.get("active") is False:
                            warnings.append(f"Configured image {li.get('name') or img_id} ({img_id}) is currently inactive!")

                if all_online_calls_ok:
                    print("OK   online EOS Cloud API connectivity & resource check completed.")

    for w in warnings:
        print(f"WARN {w}")
    for e in errors:
        print(f"ERR  {e}")

    if errors:
        print(f"\nValidation FAILED ({len(errors)} error(s), {len(warnings)} warning(s)).")
        return 1

    print(f"\nValidation PASSED (0 errors, {len(warnings)} warning(s)).")
    return 0
