"""Configuration loading, normalization, validation, and secret controls."""

from __future__ import annotations

import copy
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MIN_POLL_INTERVAL_SEC = 1.5
MIN_DIRECT_PROBE_INTERVAL_SEC = 30.0
MAX_JITTER_RATIO = 0.5
VALID_ACL_POLICIES = {"none", "ssh_only", "allow_all"}
VALID_COUNT_MODES = {"total", "new"}
VALID_SSH_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ssh-dss ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
)

PLACEHOLDER_PATTERNS = (
    re.compile(r"^YOUR_", re.IGNORECASE),
    re.compile(r"^your-", re.IGNORECASE),
    re.compile(r"^0{8}-0{4}-0{4}-0{4}-0{12}$"),
    re.compile(r"^replace[-_]?me", re.IGNORECASE),
)

TELEGRAM_TOKEN_RE = re.compile(r"(https?://api\.telegram\.org/bot)([^/\s]+)")


@dataclass(frozen=True)
class RuntimePaths:
    workdir: Path
    config_path: Path
    env_path: Path
    provisioned_path: Path
    log_path: Path
    eosctl_config_dir: Path
    lock_path: Path
    pause_path: Path


def resolve_paths(
    workdir: str | Path | None = None,
    config_path: str | Path | None = None,
) -> RuntimePaths:
    """Resolve all runtime paths with zero hardcoded filesystem locations."""
    env_home = os.environ.get("EOS_SNIPER_HOME", "").strip()
    env_cfg = os.environ.get("EOS_SNIPER_CONFIG", "").strip()

    cfg_arg = Path(config_path).expanduser() if config_path else (Path(env_cfg).expanduser() if env_cfg else None)

    if workdir:
        base = Path(workdir).expanduser().resolve()
    elif env_home:
        base = Path(env_home).expanduser().resolve()
    elif cfg_arg is not None:
        base = cfg_arg.resolve().parent
    else:
        cwd = Path.cwd().resolve()
        repo_root = Path(__file__).resolve().parent.parent
        if (cwd / "config.json").exists() or (cwd / "credentials.env").exists():
            base = cwd
        elif (repo_root / "config.json").exists() or (repo_root / "credentials.env").exists():
            base = repo_root
        else:
            base = cwd

    resolved_cfg = cfg_arg.resolve() if cfg_arg is not None else (base / "config.json")
    return RuntimePaths(
        workdir=base,
        config_path=resolved_cfg,
        env_path=base / "credentials.env",
        provisioned_path=base / "provisioned.json",
        log_path=base / "sniper.log",
        eosctl_config_dir=base / "eosctl-config",
        lock_path=base / ".sniper.lock",
        pause_path=base / ".sniper.paused",
    )


def load_env_file(env_path: Path, override: bool = False) -> dict[str, str]:
    """Load simple KEY=VALUE pairs from credentials.env into os.environ."""
    loaded: dict[str, str] = {}
    if not env_path.exists():
        return loaded
    try:
        raw_lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return loaded

    for raw in raw_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        loaded[key] = val
        if override or key not in os.environ:
            os.environ[key] = val
    return loaded


def is_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s:
        return False
    return any(p.search(s) for p in PLACEHOLDER_PATTERNS)


def check_file_permissions(path: Path) -> str | None:
    """Return a warning message if a sensitive file is readable by group/others."""
    if not path.exists():
        return None
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None
    if mode & 0o077:
        return f"{path} has loose permissions ({oct(mode)}); run `chmod 600 {path}`."
    return None


def atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def normalize_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize both new structured configs and legacy flat config.json files."""
    cfg = copy.deepcopy(raw)

    # Defaults for top-level fields
    cfg["target_count"] = int(cfg.get("target_count", 1))
    cfg["count_mode"] = str(cfg.get("count_mode", "total")).strip().lower()
    if "max_new_vms_per_run" in cfg and cfg["max_new_vms_per_run"] is not None:
        cfg["max_new_vms_per_run"] = int(cfg["max_new_vms_per_run"])
    else:
        cfg["max_new_vms_per_run"] = 0
    cfg["vm_name_prefix"] = str(cfg.get("vm_name_prefix", "eos-vm")).strip() or "eos-vm"
    cfg["disk_size_mb"] = int(cfg.get("disk_size_mb", 100000))
    cfg["image_id"] = str(cfg.get("image_id", "")).strip()
    cfg["image_name"] = str(cfg.get("image_name", "")).strip()
    cfg["products"] = list(cfg.get("products") or [])
    cfg["blocks"] = list(cfg.get("blocks") or [])

    # Filters
    filters = dict(cfg.get("filters") or {})
    filters.setdefault("allowed_architectures", ["amd64"])
    filters.setdefault("include_blocks", [])
    filters.setdefault("exclude_blocks", [])
    filters["allowed_architectures"] = [
        str(a).strip().lower() for a in (filters.get("allowed_architectures") or []) if str(a).strip()
    ]
    filters["include_blocks"] = [str(x).strip() for x in (filters.get("include_blocks") or []) if str(x).strip()]
    filters["exclude_blocks"] = [str(x).strip() for x in (filters.get("exclude_blocks") or []) if str(x).strip()]
    cfg["filters"] = filters

    # Bootstrap controls
    bootstrap = dict(cfg.get("bootstrap") or {})
    bootstrap["auto_discover_blocks"] = bool(bootstrap.get("auto_discover_blocks", False))
    bootstrap["auto_bootstrap_network"] = bool(bootstrap.get("auto_bootstrap_network", False))
    bootstrap["acl_policy"] = str(bootstrap.get("acl_policy", "ssh_only")).strip().lower()
    cfg["bootstrap"] = bootstrap

    # Rate limit controls (support legacy flat keys)
    rl = dict(cfg.get("rate_limit") or {})
    rl["poll_interval_sec"] = float(rl.get("poll_interval_sec", cfg.get("poll_interval_sec", 3.0)))
    rl["jitter_ratio"] = float(rl.get("jitter_ratio", 0.15))
    rl["direct_probe_interval_sec"] = float(
        rl.get("direct_probe_interval_sec", cfg.get("direct_probe_interval_sec", 0.0))
    )
    rl["max_backoff_sec"] = float(rl.get("max_backoff_sec", cfg.get("max_backoff_sec", 60.0)))
    rl["create_cooldown_sec"] = float(rl.get("create_cooldown_sec", 1.5))
    rl["max_create_attempts_per_cycle"] = int(rl.get("max_create_attempts_per_cycle", 3))
    rl["product_unavailable_cooldown_sec"] = float(rl.get("product_unavailable_cooldown_sec", 1800.0))
    cfg["rate_limit"] = rl

    # Safety controls
    safety = dict(cfg.get("safety") or {})
    safety["stop_on_quota_exhausted"] = bool(safety.get("stop_on_quota_exhausted", True))
    safety["stop_on_auth_error"] = bool(safety.get("stop_on_auth_error", True))
    safety["auth_error_threshold"] = int(safety.get("auth_error_threshold", 3))
    safety["max_runtime_sec"] = float(safety.get("max_runtime_sec", 0.0))
    safety["store_password_in_state"] = bool(safety.get("store_password_in_state", False))
    cfg["safety"] = safety

    # Network controls (support legacy flat keys)
    net = dict(cfg.get("network") or {})
    net["attach_ipv4"] = bool(net.get("attach_ipv4", cfg.get("attach_ipv4", True)))
    net["attach_ipv6"] = bool(net.get("attach_ipv6", cfg.get("attach_ipv6", True)))
    cfg["network"] = net

    # SSH controls (support legacy root_password)
    ssh = dict(cfg.get("ssh") or {})
    ssh["configure_ssh"] = bool(ssh.get("configure_ssh", True))
    ssh["authorized_keys"] = [str(k).strip() for k in (ssh.get("authorized_keys") or []) if str(k).strip()]
    ssh["authorized_keys_file"] = str(ssh.get("authorized_keys_file", "")).strip()
    if "root_password" not in ssh and "root_password" in cfg:
        ssh["root_password"] = str(cfg.get("root_password") or "")
    else:
        ssh["root_password"] = str(ssh.get("root_password") or "")
    ssh["sshd_port"] = int(ssh.get("sshd_port", 22))
    # Default allow_password_auth: False if SSH keys are configured, else True if password exists
    if "allow_password_auth" in ssh and ssh["allow_password_auth"] is not None:
        ssh["allow_password_auth"] = bool(ssh["allow_password_auth"])
    else:
        has_keys = bool(ssh["authorized_keys"] or ssh["authorized_keys_file"])
        ssh["allow_password_auth"] = not has_keys
    cfg["ssh"] = ssh

    # Notification controls (support legacy flat keys)
    notif = dict(cfg.get("notifications") or {})
    notif["webhook_url"] = str(notif.get("webhook_url", cfg.get("webhook_url", "")) or "").strip()
    notif["telegram_bot_token"] = str(
        notif.get("telegram_bot_token", cfg.get("telegram_bot_token", "")) or ""
    ).strip()
    notif["telegram_chat_id"] = str(
        notif.get("telegram_chat_id", cfg.get("telegram_chat_id", "")) or ""
    ).strip()
    notif["include_password"] = bool(notif.get("include_password", True))
    notif["notify_on_start"] = bool(notif.get("notify_on_start", False))
    notif["notify_on_stop"] = bool(notif.get("notify_on_stop", True))
    cfg["notifications"] = notif

    return cfg


def apply_env_overrides(cfg: dict[str, Any]) -> dict[str, Any]:
    """Overlay sensitive values from environment variables without touching disk."""
    out = copy.deepcopy(cfg)
    env = os.environ

    if env.get("EOS_SNIPER_ROOT_PASSWORD"):
        out["ssh"]["root_password"] = env["EOS_SNIPER_ROOT_PASSWORD"]
    if env.get("EOS_SNIPER_SSH_PUBLIC_KEYS"):
        extra = [ln.strip() for ln in env["EOS_SNIPER_SSH_PUBLIC_KEYS"].splitlines() if ln.strip()]
        out["ssh"]["authorized_keys"] = list(dict.fromkeys(out["ssh"]["authorized_keys"] + extra))
    if env.get("EOS_SNIPER_SSH_PUBLIC_KEY_FILE"):
        out["ssh"]["authorized_keys_file"] = env["EOS_SNIPER_SSH_PUBLIC_KEY_FILE"].strip()
    if env.get("EOS_SNIPER_TELEGRAM_BOT_TOKEN"):
        out["notifications"]["telegram_bot_token"] = env["EOS_SNIPER_TELEGRAM_BOT_TOKEN"].strip()
    if env.get("EOS_SNIPER_TELEGRAM_CHAT_ID"):
        out["notifications"]["telegram_chat_id"] = env["EOS_SNIPER_TELEGRAM_CHAT_ID"].strip()
    if env.get("EOS_SNIPER_WEBHOOK_URL"):
        out["notifications"]["webhook_url"] = env["EOS_SNIPER_WEBHOOK_URL"].strip()

    return out


def enforce_safety_bounds(cfg: dict[str, Any]) -> list[str]:
    """Clamp aggressive rate-limit parameters to safe floors. Returns warning messages."""
    warnings: list[str] = []
    rl = cfg["rate_limit"]

    if rl["poll_interval_sec"] < MIN_POLL_INTERVAL_SEC:
        warnings.append(
            f"rate_limit.poll_interval_sec ({rl['poll_interval_sec']}s) raised to safe minimum {MIN_POLL_INTERVAL_SEC}s"
        )
        rl["poll_interval_sec"] = MIN_POLL_INTERVAL_SEC

    if 0 < rl["direct_probe_interval_sec"] < MIN_DIRECT_PROBE_INTERVAL_SEC:
        warnings.append(
            f"rate_limit.direct_probe_interval_sec ({rl['direct_probe_interval_sec']}s) raised to safe minimum "
            f"{MIN_DIRECT_PROBE_INTERVAL_SEC}s"
        )
        rl["direct_probe_interval_sec"] = MIN_DIRECT_PROBE_INTERVAL_SEC
    elif rl["direct_probe_interval_sec"] < 0:
        rl["direct_probe_interval_sec"] = 0.0

    if rl["max_backoff_sec"] < rl["poll_interval_sec"]:
        rl["max_backoff_sec"] = max(rl["poll_interval_sec"] * 4.0, 30.0)
        warnings.append(f"rate_limit.max_backoff_sec adjusted to {rl['max_backoff_sec']}s")

    if rl["jitter_ratio"] < 0.0:
        rl["jitter_ratio"] = 0.0
    elif rl["jitter_ratio"] > MAX_JITTER_RATIO:
        warnings.append(f"rate_limit.jitter_ratio clamped to {MAX_JITTER_RATIO}")
        rl["jitter_ratio"] = MAX_JITTER_RATIO

    if rl["create_cooldown_sec"] < 0.5:
        rl["create_cooldown_sec"] = 0.5
    if rl["max_create_attempts_per_cycle"] < 1:
        rl["max_create_attempts_per_cycle"] = 1
    if rl["product_unavailable_cooldown_sec"] < 60.0:
        rl["product_unavailable_cooldown_sec"] = 60.0

    if cfg["safety"]["auth_error_threshold"] < 1:
        cfg["safety"]["auth_error_threshold"] = 1

    return warnings


def validate_ssh_public_key(key: str) -> bool:
    s = key.strip()
    if not s or "\n" in s or "\r" in s:
        return False
    if any(ord(ch) < 32 for ch in s):
        return False
    if not s.startswith(VALID_SSH_KEY_PREFIXES):
        return False
    parts = s.split()
    return len(parts) >= 2 and len(parts[1]) >= 20


def load_ssh_authorized_keys(cfg: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Collect and validate SSH public keys from config and optional file. Returns (keys, errors)."""
    keys: list[str] = []
    errors: list[str] = []
    ssh = cfg["ssh"]

    for raw_key in ssh.get("authorized_keys") or []:
        k = raw_key.strip()
        if not k:
            continue
        if validate_ssh_public_key(k):
            if k not in keys:
                keys.append(k)
        else:
            errors.append(f"Invalid SSH public key entry: {k[:40]!r}...")

    key_file = (ssh.get("authorized_keys_file") or "").strip()
    if key_file:
        p = Path(key_file).expanduser()
        if not p.exists():
            errors.append(f"ssh.authorized_keys_file not found: {p}")
        else:
            try:
                for line in p.read_text(encoding="utf-8").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if validate_ssh_public_key(s):
                        if s not in keys:
                            keys.append(s)
                    else:
                        errors.append(f"Invalid SSH public key in {p}: {s[:40]!r}...")
            except OSError as exc:
                errors.append(f"Failed reading ssh.authorized_keys_file {p}: {exc}")

    return keys, errors


def load_config(paths: RuntimePaths) -> tuple[dict[str, Any], list[str]]:
    """Load credentials.env + config.json, normalize, apply env overrides, and clamp bounds."""
    load_env_file(paths.env_path, override=False)
    if not paths.config_path.exists():
        raise FileNotFoundError(f"Config file not found: {paths.config_path}")
    raw = json.loads(paths.config_path.read_text(encoding="utf-8"))
    cfg = normalize_config(raw)
    cfg = apply_env_overrides(cfg)
    warnings = enforce_safety_bounds(cfg)
    return cfg, warnings


def append_block_to_config_file(config_path: Path, new_block: dict[str, Any]) -> None:
    """Persist only the newly bootstrapped block to disk without writing env-injected secrets."""
    if not config_path.exists():
        return
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    blocks = list(raw.get("blocks") or [])
    if not any(b.get("block_id") == new_block.get("block_id") for b in blocks):
        blocks.append(new_block)
        raw["blocks"] = blocks
        atomic_write_json(config_path, raw, mode=0o600)


def validate_config(cfg: dict[str, Any], paths: RuntimePaths | None = None) -> tuple[list[str], list[str]]:
    """Validate configuration schema, placeholders, SSH auth, and security hygiene."""
    errors: list[str] = []
    warnings: list[str] = []

    if cfg["target_count"] < 1:
        errors.append("target_count must be >= 1")
    if cfg["count_mode"] not in VALID_COUNT_MODES:
        errors.append(f"count_mode must be one of {sorted(VALID_COUNT_MODES)}")
    if cfg["disk_size_mb"] < 10000:
        errors.append("disk_size_mb must be >= 10000 (10 GB)")
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$", cfg["vm_name_prefix"]):
        errors.append("vm_name_prefix must match ^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$")

    if not cfg["image_id"] or is_placeholder(cfg["image_id"]):
        errors.append("image_id is missing or still a placeholder (run `sniper.py init` or `discover`)")

    if not cfg["products"]:
        errors.append("products list cannot be empty")
    else:
        for i, p in enumerate(cfg["products"]):
            if not p.get("name") or not p.get("id") or is_placeholder(p.get("id")):
                errors.append(f"products[{i}] has missing or placeholder name/id")

    if not cfg["blocks"] and not cfg["bootstrap"]["auto_discover_blocks"]:
        errors.append("blocks list is empty and bootstrap.auto_discover_blocks is false")
    for i, b in enumerate(cfg["blocks"]):
        if not b.get("block_id") or is_placeholder(b.get("block_id")):
            errors.append(f"blocks[{i}].block_id is missing or a placeholder")
        if not b.get("network_id") or is_placeholder(b.get("network_id")):
            if not cfg["bootstrap"]["auto_bootstrap_network"]:
                errors.append(
                    f"blocks[{i}].network_id is missing/placeholder (set network_id or enable auto_bootstrap_network)"
                )

    acl_policy = cfg["bootstrap"]["acl_policy"]
    if acl_policy not in VALID_ACL_POLICIES:
        errors.append(f"bootstrap.acl_policy must be one of {sorted(VALID_ACL_POLICIES)}")
    elif acl_policy == "allow_all":
        warnings.append("bootstrap.acl_policy is 'allow_all' (exposes all ports); prefer 'ssh_only' or 'none'.")

    ssh = cfg["ssh"]
    if not (1 <= ssh["sshd_port"] <= 65535):
        errors.append("ssh.sshd_port must be between 1 and 65535")

    keys, key_errors = load_ssh_authorized_keys(cfg)
    errors.extend(key_errors)

    if ssh["configure_ssh"]:
        pw = ssh["root_password"]
        if pw and is_placeholder(pw):
            errors.append("ssh.root_password is still a placeholder")
        if not keys and not pw:
            errors.append(
                "ssh.configure_ssh is true, but neither ssh.authorized_keys nor ssh.root_password is set"
            )
        if not keys and pw:
            warnings.append("No SSH public keys configured; consider adding ssh.authorized_keys and disabling password auth.")
        if ssh["allow_password_auth"] and pw and len(pw) < 12:
            warnings.append("ssh.root_password is shorter than 12 characters; use a strong password or SSH key auth.")
        if ssh["allow_password_auth"] and not pw:
            warnings.append("ssh.allow_password_auth is true but no root_password is set.")

    notif = cfg["notifications"]
    if notif["include_password"] and ssh["root_password"] and notif["webhook_url"]:
        warnings.append(
            "notifications.include_password is true with webhook_url configured; set it to false if posting to a shared channel."
        )
    if bool(notif["telegram_bot_token"]) != bool(notif["telegram_chat_id"]):
        errors.append("Both notifications.telegram_bot_token and notifications.telegram_chat_id must be set together.")

    if cfg["rate_limit"]["direct_probe_interval_sec"] > 0:
        warnings.append(
            "rate_limit.direct_probe_interval_sec > 0 sends periodic create probes and may increase HTTP 429 rate limits."
        )

    if paths is not None:
        for p in (paths.config_path, paths.env_path, paths.provisioned_path):
            perm_warn = check_file_permissions(p)
            if perm_warn:
                warnings.append(perm_warn)

    return errors, warnings


def collect_secrets(cfg: dict[str, Any]) -> list[str]:
    """Gather configured secret values for log redaction."""
    candidates = [
        cfg.get("ssh", {}).get("root_password", ""),
        cfg.get("notifications", {}).get("telegram_bot_token", ""),
        cfg.get("notifications", {}).get("webhook_url", ""),
        os.environ.get("EOS_CLIENT_SECRET", ""),
    ]
    return [c for c in candidates if isinstance(c, str) and len(c) >= 6]


def redact_text(text: str, secrets: list[str] | None = None) -> str:
    """Mask Telegram bot URLs and any configured secret literals in log/error text."""
    if not text:
        return text
    out = TELEGRAM_TOKEN_RE.sub(r"\1***REDACTED***", text)
    for secret in secrets or ():
        if secret and secret in out:
            out = out.replace(secret, "***REDACTED***")
    return out
