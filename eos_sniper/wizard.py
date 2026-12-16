"""Interactive init wizard, live resource discovery, and configuration validator."""

from __future__ import annotations

import getpass
import json
import os
import shutil
from pathlib import Path
from typing import Any

from .config import (
    RuntimePaths,
    atomic_write_json,
    enforce_safety_bounds,
    load_config,
    normalize_config,
    validate_config,
)
from .eosctl import EosctlClient


def _prompt(text: str, default: str = "") -> str:
    suffix = f" [{default}]" if default != "" else ""
    try:
        val = input(f"{text}{suffix}: ").strip()
    except EOFError:
        return default
    return val if val != "" else default


def _prompt_bool(text: str, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    val = _prompt(f"{text} ({hint})", "").lower()
    if not val:
        return default
    return val in ("y", "yes", "1", "true")


def _parse_indices(raw: str, max_idx: int) -> list[int]:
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


def run_discover(client: EosctlClient, as_json: bool = False) -> int:
    """Read-only inspection of EOS Cloud blocks, networks, active products, images, and VMs."""
    if not client.binary_path():
        print(f"ERROR: eosctl binary not found ({client.binary}). Install eosctl first.")
        return 1

    blocks_res = client.list_blocks()
    if not blocks_res.ok or not isinstance(blocks_res.data, list):
        print(f"ERROR: Failed to list blocks ({blocks_res.error_kind}): {blocks_res.stderr}")
        print("Hint: configure credentials.env or run `eosctl login`.")
        return 1

    nets_res = client.list_networks()
    prods_res = client.list_products()
    imgs_res = client.list_images()
    vms_res = client.list_vms()

    blocks = blocks_res.data
    nets = nets_res.data if (nets_res.ok and isinstance(nets_res.data, list)) else []
    prods = [p for p in (prods_res.data if (prods_res.ok and isinstance(prods_res.data, list)) else []) if p.get("active")]
    imgs = [i for i in (imgs_res.data if (imgs_res.ok and isinstance(imgs_res.data, list)) else []) if i.get("active", True)]
    vms = vms_res.data if (vms_res.ok and isinstance(vms_res.data, list)) else []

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
    for b in blocks:
        acts = b.get("_actions") or []
        state = "OPEN" if "vms:_create" in acts else "closed"
        print(f"  {b.get('name', '?'):<16} arch={b.get('architecture', '?'):<8} vms:_create={state:<6} id={b.get('id')}")

    print("\n=== Networks ===")
    if not nets:
        print("  (none)")
    for n in nets:
        acls = ",".join(n.get("acl_ids") or [])
        print(f"  {n.get('name', '?'):<20} status={n.get('status', '?'):<8} block={n.get('block_id')} id={n.get('id')} acls={acls}")

    print("\n=== Active VM Products ===")
    prods_sorted = sorted(prods, key=lambda p: (p.get("ram_size", 0), p.get("cpu_count", 0), p.get("name", "")))
    for p in prods_sorted:
        ram_gb = (p.get("ram_size") or 0) / 1024.0
        print(
            f"  {p.get('name', '?'):<12} {p.get('cpu_count', '?')} vCPU / {ram_gb:5.1f} GiB  "
            f"arch={p.get('architecture', '?'):<6} id={p.get('id')}"
        )

    print("\n=== Active VM Images ===")
    for img in sorted(imgs, key=lambda x: x.get("name", "")):
        print(f"  {img.get('name', '?'):<28} arch={img.get('architecture', '?'):<6} id={img.get('id')}")

    print(f"\n=== Existing VMs ({len(vms)}) ===")
    if not vms:
        print("  (none)")
    for v in vms:
        print(
            f"  {v.get('name', '?'):<18} status={v.get('status', '?')}/{v.get('power_state', '?'):<8} "
            f"block={v.get('block_id')} id={v.get('id')}"
        )
    return 0


def run_init_wizard(
    paths: RuntimePaths,
    client: EosctlClient,
    force: bool = False,
    from_example: bool = False,
) -> int:
    """Create config.json (0600) either from example templates or via live interactive wizard."""
    paths.workdir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parent.parent

    if paths.config_path.exists() and not force:
        if not _prompt_bool(f"{paths.config_path} already exists. Overwrite?", False):
            print("Aborted.")
            return 0

    if from_example:
        src_cfg = repo_root / "config.example.json"
        if not src_cfg.exists():
            print(f"ERROR: template not found: {src_cfg}")
            return 1
        shutil.copyfile(src_cfg, paths.config_path)
        os.chmod(paths.config_path, 0o600)
        src_env = repo_root / "credentials.example.env"
        if src_env.exists() and not paths.env_path.exists():
            shutil.copyfile(src_env, paths.env_path)
            os.chmod(paths.env_path, 0o600)
        print(f"Created {paths.config_path} (mode 0600).")
        if paths.env_path.exists():
            print(f"Credentials template ready at {paths.env_path} (mode 0600).")
        print("Edit the files and run `python3 sniper.py validate --online`.")
        return 0

    print("=== eos-sniper Interactive Setup Wizard ===")
    if not paths.env_path.exists():
        src_env = repo_root / "credentials.example.env"
        if src_env.exists():
            shutil.copyfile(src_env, paths.env_path)
            os.chmod(paths.env_path, 0o600)
            print(f"Created {paths.env_path} (0600). Fill EOS_CLIENT_ID / EOS_CLIENT_SECRET or run `eosctl login`.")

    if not client.binary_path():
        print(f"ERROR: `{client.binary}` not found in PATH. Install eosctl or re-run with `--from-example`.")
        return 1

    print("\nFetching live resources from EOS Cloud...")
    blocks_res = client.list_blocks()
    if not blocks_res.ok or not isinstance(blocks_res.data, list):
        print(f"ERROR: Could not query EOS API ({blocks_res.error_kind}): {blocks_res.stderr}")
        print("Please configure credentials.env (or run `eosctl login`) and try again, or use `--from-example`.")
        return 1

    nets_res = client.list_networks()
    prods_res = client.list_products()
    imgs_res = client.list_images()

    blocks = blocks_res.data
    nets = nets_res.data if (nets_res.ok and isinstance(nets_res.data, list)) else []
    prods = sorted(
        [p for p in (prods_res.data if (prods_res.ok and isinstance(prods_res.data, list)) else []) if p.get("active")],
        key=lambda p: (-(p.get("ram_size") or 0), -(p.get("cpu_count") or 0), p.get("name", "")),
    )
    imgs = sorted(
        [i for i in (imgs_res.data if (imgs_res.ok and isinstance(imgs_res.data, list)) else []) if i.get("active", True)],
        key=lambda x: x.get("name", ""),
    )

    # 1. Select blocks
    print("\nAvailable Blocks:")
    net_by_block = {n.get("block_id"): n for n in nets if n.get("block_id")}
    for idx, b in enumerate(blocks, 1):
        net = net_by_block.get(b["id"])
        net_info = f"net={net['name']}" if net else "no network yet"
        open_flag = "OPEN" if "vms:_create" in (b.get("_actions") or []) else "closed"
        print(f"  [{idx}] {b['name']:<16} arch={b.get('architecture', '?'):<6} status={open_flag:<6} ({net_info})")
    sel_blocks_raw = _prompt("Select block numbers (comma-separated or 'all')", "all")
    sel_block_idxs = _parse_indices(sel_blocks_raw, len(blocks)) or list(range(1, len(blocks) + 1))

    selected_blocks: list[dict[str, Any]] = []
    missing_net = False
    for idx in sel_block_idxs:
        b = blocks[idx - 1]
        net = net_by_block.get(b["id"])
        if not net:
            missing_net = True
        acl_ids = (net.get("acl_ids") or []) if net else []
        selected_blocks.append(
            {
                "name": b["name"],
                "block_id": b["id"],
                "network_id": net["id"] if net else "",
                "acl_id": acl_ids[0] if acl_ids else "",
            }
        )

    # 2. Select products (ordered priority)
    print("\nActive VM Products:")
    for idx, p in enumerate(prods, 1):
        ram_gb = (p.get("ram_size") or 0) / 1024.0
        print(f"  [{idx}] {p['name']:<12} {p.get('cpu_count', '?')} vCPU / {ram_gb:5.1f} GiB  arch={p.get('architecture', '?')}")
    sel_prods_raw = _prompt("Select product numbers in priority order (e.g. 1,2)", "1")
    sel_prod_idxs = _parse_indices(sel_prods_raw, len(prods)) or [1]
    selected_products = [
        {
            "name": prods[i - 1]["name"],
            "id": prods[i - 1]["id"],
            "ram_gb": round((prods[i - 1].get("ram_size") or 0) / 1024.0, 2),
        }
        for i in sel_prod_idxs
    ]

    # 3. Select image
    print("\nActive VM Images:")
    default_img_idx = 1
    for idx, img in enumerate(imgs, 1):
        if "debian 13" in img.get("name", "").lower():
            default_img_idx = idx
        print(f"  [{idx}] {img['name']} (arch={img.get('architecture', '?')})")
    sel_img_idx = (_parse_indices(_prompt("Select image number", str(default_img_idx)), len(imgs)) or [default_img_idx])[0]
    chosen_img = imgs[sel_img_idx - 1]

    # 4. Sizing & count controls
    disk_size_mb = int(_prompt("Disk size in MB", "100000"))
    target_count = int(_prompt("Target VM count", "1"))
    vm_name_prefix = _prompt("VM name prefix", "eos-vm")

    # 5. SSH security settings
    print("\nSSH Access Configuration (recommended: SSH public key only):")
    detected_key = ""
    for cand in (Path.home() / ".ssh" / "id_ed25519.pub", Path.home() / ".ssh" / "id_rsa.pub"):
        if cand.exists():
            detected_key = str(cand)
            break
    key_file = _prompt("SSH public key file path (leave empty to skip)", detected_key)
    allow_pw = _prompt_bool("Enable root password SSH login?", not bool(key_file))
    root_password = ""
    if allow_pw or not key_file:
        root_password = getpass.getpass("Root password (leave empty to supply via EOS_SNIPER_ROOT_PASSWORD env): ").strip()

    # 6. Control policies
    poll_interval = float(_prompt("Poll interval seconds (>= 1.5)", "3.0"))
    auto_discover = _prompt_bool("Auto-discover newly added blocks?", False)
    auto_net = _prompt_bool("Auto-create network if missing in a block?", missing_net)
    acl_policy = _prompt("ACL policy for auto-bootstrapped networks (none / ssh_only / allow_all)", "ssh_only")
    tg_token = _prompt("Telegram bot token (optional, or set EOS_SNIPER_TELEGRAM_BOT_TOKEN)", "")
    tg_chat = _prompt("Telegram chat ID (optional)", "") if tg_token else ""

    cfg = normalize_config(
        {
            "target_count": target_count,
            "count_mode": "total",
            "max_new_vms_per_run": target_count,
            "vm_name_prefix": vm_name_prefix,
            "disk_size_mb": disk_size_mb,
            "image_id": chosen_img["id"],
            "image_name": chosen_img["name"],
            "products": selected_products,
            "blocks": selected_blocks,
            "filters": {
                "allowed_architectures": ["amd64"],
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
                "configure_ssh": True,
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
                "include_password": False,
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
    print("  1. python3 sniper.py validate --online")
    print("  2. python3 sniper.py run --dry-run --once")
    print("  3. python3 sniper.py run   (or `python3 sniper.py install-service --enable --start`)")
    return 0


def run_validate(
    paths: RuntimePaths,
    client: EosctlClient,
    online: bool = False,
    fix_perms: bool = False,
) -> int:
    """Validate configuration, security hygiene, eosctl availability, and optional online IDs."""
    if fix_perms:
        for p in (paths.config_path, paths.env_path, paths.provisioned_path):
            if p.exists():
                os.chmod(p, 0o600)
                print(f"Fixed permissions to 0600: {p}")
        if paths.eosctl_config_dir.exists():
            os.chmod(paths.eosctl_config_dir, 0o700)
            print(f"Fixed permissions to 0700: {paths.eosctl_config_dir}")

    try:
        cfg, clamp_warnings = load_config(paths)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}")
        return 1
    except Exception as exc:
        print(f"ERROR: Failed to parse {paths.config_path}: {exc}")
        return 1

    errors, warnings = validate_config(cfg, paths=paths)
    warnings = clamp_warnings + warnings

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
            b_res = client.list_blocks()
            if not b_res.ok or not isinstance(b_res.data, list):
                errors.append(f"Online auth/API check failed ({b_res.error_kind}): {b_res.stderr}")
            else:
                live_blocks = {b["id"]: b for b in b_res.data}
                for bcfg in cfg["blocks"]:
                    if bcfg["block_id"] not in live_blocks:
                        errors.append(f"Configured block_id not found in EOS Cloud: {bcfg['block_id']} ({bcfg.get('name')})")

                n_res = client.list_networks()
                if n_res.ok and isinstance(n_res.data, list):
                    live_nets = {n["id"]: n for n in n_res.data}
                    for bcfg in cfg["blocks"]:
                        nid = bcfg.get("network_id")
                        if nid and nid not in live_nets:
                            errors.append(f"Configured network_id not found: {nid} (block {bcfg.get('name')})")

                p_res = client.list_products()
                if p_res.ok and isinstance(p_res.data, list):
                    live_prods = {p["id"]: p for p in p_res.data}
                    for pcfg in cfg["products"]:
                        lp = live_prods.get(pcfg["id"])
                        if not lp:
                            errors.append(f"Configured product_id not found: {pcfg['id']} ({pcfg.get('name')})")
                        elif not lp.get("active"):
                            warnings.append(f"Configured product {pcfg.get('name')} ({pcfg['id']}) is currently inactive!")

                i_res = client.list_images()
                if i_res.ok and isinstance(i_res.data, list):
                    live_imgs = {i["id"]: i for i in i_res.data}
                    if cfg["image_id"] not in live_imgs:
                        errors.append(f"Configured image_id not found: {cfg['image_id']}")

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
