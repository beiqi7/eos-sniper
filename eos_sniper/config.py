"""Configuration loading, normalization, validation, and secret controls."""

from __future__ import annotations

import base64
import binascii
import copy
import json
import logging
import math
import os
import re
import stat
import tempfile
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOG = logging.getLogger("eos-sniper")

MIN_POLL_INTERVAL_SEC = 1.5
MIN_DIRECT_PROBE_INTERVAL_SEC = 30.0
MAX_JITTER_RATIO = 0.5
VALID_ACL_POLICIES = {"none", "ssh_only", "allow_all"}
VALID_COUNT_MODES = {"total", "new"}
VALID_SSH_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
)

RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
TELEGRAM_BOT_TOKEN_FORMAT_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{20,}$")
TELEGRAM_CHAT_ID_FORMAT_RE = re.compile(r"^-?\d+$|^@[A-Za-z0-9_]{5,}$")

PLACEHOLDER_PATTERNS = (
    re.compile(r"^YOUR_", re.IGNORECASE),
    re.compile(r"^your-", re.IGNORECASE),
    re.compile(r"^0{8}-0{4}-0{4}-0{4}-0{12}$"),
    re.compile(r"^replace[-_]?me", re.IGNORECASE),
)

TELEGRAM_TOKEN_RE = re.compile(r"(https?://api\.telegram\.org/bot)([^/\s]+)")
BEARER_TOKEN_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
URL_SECRET_QUERY_RE = re.compile(
    r"(https?://[^\s\"'<>]*?[?&](?:token|access_token|api_key|apikey|key|secret|password|sig|signature)=)([^&\s\"'<>]+)",
    re.IGNORECASE,
)

ALLOWED_ENV_EXACT = frozenset({"EOS_CLIENT_ID", "EOS_CLIENT_SECRET", "EOS_NO_TELEMETRY"})
ALLOWED_ENV_PREFIX = "EOS_SNIPER_"
SECRET_CHILD_ENV_VARS = frozenset(
    {
        "EOS_SNIPER_ROOT_PASSWORD",
        "EOS_SNIPER_SSH_PUBLIC_KEYS",
        "EOS_SNIPER_TELEGRAM_BOT_TOKEN",
        "EOS_SNIPER_TELEGRAM_CHAT_ID",
        "EOS_SNIPER_WEBHOOK_URL",
    }
)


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


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant: {val!r} (NaN/Infinity are not allowed)")


def load_json_strict(text: str) -> Any:
    """Parse JSON rejecting non-standard NaN/Infinity constants."""
    return json.loads(text, parse_constant=_reject_json_constant)


def _parse_bool(val: Any, field: str, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise ValueError(f"Invalid boolean value for {field}: {val!r} (expected true/false)")


def _parse_int(val: Any, field: str, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"Invalid integer value for {field}: boolean {val!r} is not allowed")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"Invalid integer value for {field}: {val!r}")
        return int(val)
    if isinstance(val, str):
        try:
            return int(val.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid integer value for {field}: {val!r}") from exc
    raise ValueError(f"Invalid integer value for {field}: {val!r}")


def _parse_float(val: Any, field: str, default: float) -> float:
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"Invalid number for {field}: boolean {val!r} is not allowed")
    try:
        out = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid number for {field}: {val!r}") from exc
    if not math.isfinite(out):
        raise ValueError(f"Non-finite number for {field}: {val!r}")
    return out


def _as_dict(val: Any, field: str) -> dict[str, Any]:
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"{field} must be a JSON object")
    return dict(val)


def _as_list(val: Any, field: str) -> list[Any]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"{field} must be a JSON list")
    return list(val)


def _parse_env_value(raw_val: str) -> str:
    """Parse an env file value supporting quotes, escapes, and inline comments safely."""
    val = raw_val.strip()
    if not val:
        return ""

    # Single-quoted value: literal until matching closing ', optional trailing # comment.
    if val[0] == "'":
        end_idx = val.find("'", 1)
        if end_idx != -1:
            rest = val[end_idx + 1 :].strip()
            if not rest or rest.startswith("#"):
                return val[1:end_idx]

    # Double-quoted value: handle common escapes and optional trailing # comment.
    if val[0] == '"':
        chars: list[str] = []
        i = 1
        n = len(val)
        while i < n:
            ch = val[i]
            if ch == "\\" and i + 1 < n:
                nxt = val[i + 1]
                if nxt == "n":
                    chars.append("\n")
                elif nxt == "r":
                    chars.append("\r")
                elif nxt == "t":
                    chars.append("\t")
                elif nxt in ('"', "\\"):
                    chars.append(nxt)
                else:
                    chars.append("\\" + nxt)
                i += 2
                continue
            if ch == '"':
                rest = val[i + 1 :].strip()
                if not rest or rest.startswith("#"):
                    return "".join(chars)
                break
            chars.append(ch)
            i += 1

    # Unquoted value: strip inline # comments ONLY when preceded by whitespace
    # so passwords like `My#Pass123!` remain intact.
    for idx, ch in enumerate(val):
        if ch == "#" and idx > 0 and val[idx - 1] in (" ", "\t"):
            return val[:idx].rstrip(" \t")
    return val


def _is_allowed_env_key(key: str, trusted_owner: bool) -> bool:
    if key in ALLOWED_ENV_EXACT:
        return True
    if key.startswith(ALLOWED_ENV_PREFIX):
        if key == "EOS_SNIPER_EOSCTL_BIN" and not trusted_owner:
            return False
        return True
    return False


def filter_child_env(env: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of env with eos-sniper secret variables stripped for child processes."""
    return {k: v for k, v in env.items() if k not in SECRET_CHILD_ENV_VARS}


def load_env_file(env_path: Path, override: bool = False) -> dict[str, str]:
    """Load allowlisted KEY=VALUE pairs from credentials.env into os.environ safely."""
    loaded: dict[str, str] = {}
    try:
        lst = os.lstat(env_path)
    except OSError:
        return loaded

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        LOG.warning("Refusing to load non-regular or symlink env file: %s", env_path)
        return loaded

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(env_path), flags)
    except OSError:
        return loaded

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            LOG.warning("Refusing to load non-regular env file: %s", env_path)
            return loaded
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o022:
            LOG.warning(
                "Refusing to load group/world-writable env file (%s): %s; run `chmod 600 %s`.",
                oct(mode),
                env_path,
                env_path,
            )
            return loaded
        euid = os.geteuid() if hasattr(os, "geteuid") else st.st_uid
        trusted_owner = st.st_uid in (euid, 0)
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            raw_lines = f.read().splitlines()
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return loaded

    for raw in raw_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not key or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        if not _is_allowed_env_key(key, trusted_owner=trusted_owner):
            continue
        val = _parse_env_value(raw_val)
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


def validate_webhook_url(url: str) -> tuple[str | None, str | None]:
    """Validate notifications.webhook_url. Returns (error_message, warning_message)."""
    s = (url or "").strip()
    if not s:
        return None, None
    if is_placeholder(s):
        return "notifications.webhook_url is still a placeholder", None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in s):
        return "notifications.webhook_url must not contain whitespace or control characters", None
    try:
        parsed = urllib.parse.urlparse(s)
    except ValueError as exc:
        return f"notifications.webhook_url is invalid: {exc}", None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return (
            f"notifications.webhook_url scheme {parsed.scheme!r} is not allowed; only http:// and https:// are supported",
            None,
        )
    if not parsed.netloc or not parsed.hostname:
        return "notifications.webhook_url must include a valid host", None
    if scheme == "http":
        return (
            None,
            "notifications.webhook_url uses unencrypted http://; prefer https:// (especially when sending passwords).",
        )
    return None, None


def check_file_permissions(path: Path) -> str | None:
    """Return a warning message if a sensitive file or directory is accessible by group/others."""
    if not path.exists():
        return None
    try:
        st = path.stat()
        mode = stat.S_IMODE(st.st_mode)
    except OSError:
        return None
    if mode & 0o077:
        rec = "700" if stat.S_ISDIR(st.st_mode) else "600"
        return f"{path} has loose permissions ({oct(mode)}); run `chmod {rec} {path}`."
    return None


def atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def normalize_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize both new structured configs and legacy flat config.json files."""
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")
    cfg = copy.deepcopy(raw)

    # Defaults for top-level fields
    cfg["target_count"] = _parse_int(cfg.get("target_count"), "target_count", 1)
    cfg["count_mode"] = str(cfg.get("count_mode", "total")).strip().lower()
    cfg["max_new_vms_per_run"] = _parse_int(cfg.get("max_new_vms_per_run"), "max_new_vms_per_run", 0)
    cfg["vm_name_prefix"] = str(cfg.get("vm_name_prefix", "eos-vm")).strip() or "eos-vm"
    cfg["disk_size_mb"] = _parse_int(cfg.get("disk_size_mb"), "disk_size_mb", 100000)
    cfg["image_id"] = str(cfg.get("image_id", "")).strip()
    cfg["image_name"] = str(cfg.get("image_name", "")).strip()
    cfg["products"] = _as_list(cfg.get("products"), "products")
    cfg["blocks"] = _as_list(cfg.get("blocks"), "blocks")

    # Filters
    filters = _as_dict(cfg.get("filters"), "filters")
    filters.setdefault("allowed_architectures", ["amd64"])
    filters.setdefault("include_blocks", [])
    filters.setdefault("exclude_blocks", [])
    filters["allowed_architectures"] = [
        str(a).strip().lower()
        for a in _as_list(filters.get("allowed_architectures"), "filters.allowed_architectures")
        if str(a).strip()
    ]
    filters["include_blocks"] = [
        str(x).strip() for x in _as_list(filters.get("include_blocks"), "filters.include_blocks") if str(x).strip()
    ]
    filters["exclude_blocks"] = [
        str(x).strip() for x in _as_list(filters.get("exclude_blocks"), "filters.exclude_blocks") if str(x).strip()
    ]
    cfg["filters"] = filters

    # Bootstrap controls
    bootstrap = _as_dict(cfg.get("bootstrap"), "bootstrap")
    bootstrap["auto_discover_blocks"] = _parse_bool(
        bootstrap.get("auto_discover_blocks"), "bootstrap.auto_discover_blocks", False
    )
    bootstrap["auto_bootstrap_network"] = _parse_bool(
        bootstrap.get("auto_bootstrap_network"), "bootstrap.auto_bootstrap_network", False
    )
    bootstrap["acl_policy"] = str(bootstrap.get("acl_policy", "ssh_only")).strip().lower()
    cfg["bootstrap"] = bootstrap

    # Rate limit controls (support legacy flat keys)
    rl = _as_dict(cfg.get("rate_limit"), "rate_limit")
    rl["poll_interval_sec"] = _parse_float(
        rl.get("poll_interval_sec", cfg.get("poll_interval_sec")), "rate_limit.poll_interval_sec", 3.0
    )
    rl["jitter_ratio"] = _parse_float(rl.get("jitter_ratio"), "rate_limit.jitter_ratio", 0.15)
    rl["direct_probe_interval_sec"] = _parse_float(
        rl.get("direct_probe_interval_sec", cfg.get("direct_probe_interval_sec")),
        "rate_limit.direct_probe_interval_sec",
        0.0,
    )
    rl["max_backoff_sec"] = _parse_float(
        rl.get("max_backoff_sec", cfg.get("max_backoff_sec")), "rate_limit.max_backoff_sec", 60.0
    )
    rl["create_cooldown_sec"] = _parse_float(rl.get("create_cooldown_sec"), "rate_limit.create_cooldown_sec", 1.5)
    rl["max_create_attempts_per_cycle"] = _parse_int(
        rl.get("max_create_attempts_per_cycle"), "rate_limit.max_create_attempts_per_cycle", 3
    )
    rl["product_unavailable_cooldown_sec"] = _parse_float(
        rl.get("product_unavailable_cooldown_sec"), "rate_limit.product_unavailable_cooldown_sec", 1800.0
    )
    cfg["rate_limit"] = rl

    # Safety controls
    safety = _as_dict(cfg.get("safety"), "safety")
    safety["stop_on_quota_exhausted"] = _parse_bool(
        safety.get("stop_on_quota_exhausted"), "safety.stop_on_quota_exhausted", True
    )
    safety["stop_on_auth_error"] = _parse_bool(
        safety.get("stop_on_auth_error"), "safety.stop_on_auth_error", True
    )
    safety["auth_error_threshold"] = _parse_int(safety.get("auth_error_threshold"), "safety.auth_error_threshold", 3)
    safety["max_runtime_sec"] = _parse_float(safety.get("max_runtime_sec"), "safety.max_runtime_sec", 0.0)
    safety["store_password_in_state"] = _parse_bool(
        safety.get("store_password_in_state"), "safety.store_password_in_state", False
    )
    cfg["safety"] = safety

    # Network controls (support legacy flat keys)
    net = _as_dict(cfg.get("network"), "network")
    net["attach_ipv4"] = _parse_bool(net.get("attach_ipv4", cfg.get("attach_ipv4")), "network.attach_ipv4", True)
    net["attach_ipv6"] = _parse_bool(net.get("attach_ipv6", cfg.get("attach_ipv6")), "network.attach_ipv6", True)
    cfg["network"] = net

    # SSH controls (support legacy root_password; None means auto-resolve after env overrides)
    ssh = _as_dict(cfg.get("ssh"), "ssh")
    ssh["configure_ssh"] = _parse_bool(ssh.get("configure_ssh"), "ssh.configure_ssh", True)
    ssh["authorized_keys"] = [
        str(k).strip() for k in _as_list(ssh.get("authorized_keys"), "ssh.authorized_keys") if str(k).strip()
    ]
    ssh["authorized_keys_file"] = str(ssh.get("authorized_keys_file", "")).strip()
    if "root_password" not in ssh and "root_password" in cfg:
        ssh["root_password"] = str(cfg.get("root_password") or "")
    else:
        ssh["root_password"] = str(ssh.get("root_password") or "")
    ssh["sshd_port"] = _parse_int(ssh.get("sshd_port"), "ssh.sshd_port", 22)
    if "allow_password_auth" in ssh and ssh["allow_password_auth"] is not None:
        ssh["allow_password_auth"] = _parse_bool(ssh["allow_password_auth"], "ssh.allow_password_auth", False)
    else:
        ssh["allow_password_auth"] = None
    cfg["ssh"] = ssh

    # Notification controls (support legacy flat keys; include_password stays True by default)
    notif = _as_dict(cfg.get("notifications"), "notifications")
    notif["webhook_url"] = str(notif.get("webhook_url", cfg.get("webhook_url", "")) or "").strip()
    notif["telegram_bot_token"] = str(
        notif.get("telegram_bot_token", cfg.get("telegram_bot_token", "")) or ""
    ).strip()
    notif["telegram_chat_id"] = str(
        notif.get("telegram_chat_id", cfg.get("telegram_chat_id", "")) or ""
    ).strip()
    notif["include_password"] = _parse_bool(notif.get("include_password"), "notifications.include_password", True)
    notif["notify_on_start"] = _parse_bool(notif.get("notify_on_start"), "notifications.notify_on_start", False)
    notif["notify_on_stop"] = _parse_bool(notif.get("notify_on_stop"), "notifications.notify_on_stop", True)
    cfg["notifications"] = notif

    return cfg


def _has_effective_ssh_keys(cfg: dict[str, Any]) -> bool:
    """Return True if at least one SSH key is loaded (or a non-empty key file path is configured)."""
    keys, _ = load_ssh_authorized_keys(cfg)
    if keys:
        return True
    ssh = cfg.get("ssh") or {}
    key_file = (ssh.get("authorized_keys_file") or "").strip()
    if key_file and not Path(key_file).expanduser().exists():
        # Missing file still expresses key-auth intent; validate_config reports the missing file.
        return True
    return False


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

    # Resolve auto (None) allow_password_auth AFTER env overrides using effective SSH keys
    if out["ssh"].get("allow_password_auth") is None:
        out["ssh"]["allow_password_auth"] = not _has_effective_ssh_keys(out)

    return out


def enforce_safety_bounds(cfg: dict[str, Any]) -> list[str]:
    """Clamp aggressive or non-finite rate-limit parameters to safe floors. Returns warning messages."""
    warnings: list[str] = []
    rl = cfg["rate_limit"]

    def _ensure_finite(container: dict[str, Any], key: str, label: str, fallback: float) -> float:
        val = container.get(key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            warnings.append(f"{label} ({val!r}) is not finite; reset to {fallback}")
            container[key] = fallback
            return fallback
        fval = float(val)
        container[key] = fval
        return fval

    poll = _ensure_finite(rl, "poll_interval_sec", "rate_limit.poll_interval_sec", MIN_POLL_INTERVAL_SEC)
    probe = _ensure_finite(rl, "direct_probe_interval_sec", "rate_limit.direct_probe_interval_sec", 0.0)
    max_backoff = _ensure_finite(rl, "max_backoff_sec", "rate_limit.max_backoff_sec", 60.0)
    jitter = _ensure_finite(rl, "jitter_ratio", "rate_limit.jitter_ratio", 0.15)
    create_cd = _ensure_finite(rl, "create_cooldown_sec", "rate_limit.create_cooldown_sec", 1.5)
    prod_cd = _ensure_finite(
        rl, "product_unavailable_cooldown_sec", "rate_limit.product_unavailable_cooldown_sec", 1800.0
    )
    _ensure_finite(cfg["safety"], "max_runtime_sec", "safety.max_runtime_sec", 0.0)

    if poll < MIN_POLL_INTERVAL_SEC:
        warnings.append(
            f"rate_limit.poll_interval_sec ({poll}s) raised to safe minimum {MIN_POLL_INTERVAL_SEC}s"
        )
        rl["poll_interval_sec"] = MIN_POLL_INTERVAL_SEC

    if 0 < probe < MIN_DIRECT_PROBE_INTERVAL_SEC:
        warnings.append(
            f"rate_limit.direct_probe_interval_sec ({probe}s) raised to safe minimum "
            f"{MIN_DIRECT_PROBE_INTERVAL_SEC}s"
        )
        rl["direct_probe_interval_sec"] = MIN_DIRECT_PROBE_INTERVAL_SEC
    elif probe < 0:
        rl["direct_probe_interval_sec"] = 0.0

    if max_backoff < rl["poll_interval_sec"]:
        rl["max_backoff_sec"] = max(rl["poll_interval_sec"] * 4.0, 30.0)
        warnings.append(f"rate_limit.max_backoff_sec adjusted to {rl['max_backoff_sec']}s")

    if jitter < 0.0:
        rl["jitter_ratio"] = 0.0
    elif jitter > MAX_JITTER_RATIO:
        warnings.append(f"rate_limit.jitter_ratio clamped to {MAX_JITTER_RATIO}")
        rl["jitter_ratio"] = MAX_JITTER_RATIO

    if create_cd < 0.5:
        rl["create_cooldown_sec"] = 0.5
    if isinstance(rl.get("max_create_attempts_per_cycle"), bool) or rl["max_create_attempts_per_cycle"] < 1:
        rl["max_create_attempts_per_cycle"] = 1
    if prod_cd < 60.0:
        rl["product_unavailable_cooldown_sec"] = 60.0

    if isinstance(cfg["safety"].get("auth_error_threshold"), bool) or cfg["safety"]["auth_error_threshold"] < 1:
        cfg["safety"]["auth_error_threshold"] = 1

    return warnings


def validate_ssh_public_key(key: str) -> bool:
    s = key.strip()
    if not s or "\n" in s or "\r" in s:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return False
    if not s.startswith(VALID_SSH_KEY_PREFIXES):
        return False
    parts = s.split()
    if len(parts) < 2 or len(parts[1]) < 20:
        return False
    try:
        decoded = base64.b64decode(parts[1].encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) >= 16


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
    raw = load_json_strict(paths.config_path.read_text(encoding="utf-8"))
    cfg = normalize_config(raw)
    cfg = apply_env_overrides(cfg)
    warnings = enforce_safety_bounds(cfg)
    return cfg, warnings


def append_block_to_config_file(config_path: Path, new_block: dict[str, Any]) -> None:
    """Persist a newly bootstrapped block (or patch empty/placeholder IDs) without writing env secrets."""
    if not config_path.exists():
        return
    raw = load_json_strict(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return
    blocks = list(raw.get("blocks") or [])
    target_bid = new_block.get("block_id")
    new_nid = str(new_block.get("network_id") or "").strip()
    new_acl = str(new_block.get("acl_id") or "").strip()
    new_name = str(new_block.get("name") or "").strip()

    changed = False
    found = False
    for idx, existing in enumerate(blocks):
        if isinstance(existing, dict) and existing.get("block_id") == target_bid:
            found = True
            patched = dict(existing)
            cur_nid = str(patched.get("network_id") or "").strip()
            cur_acl = str(patched.get("acl_id") or "").strip()
            cur_name = str(patched.get("name") or "").strip()
            if (not cur_nid or is_placeholder(cur_nid)) and new_nid and not is_placeholder(new_nid):
                patched["network_id"] = new_nid
                changed = True
            if (not cur_acl or is_placeholder(cur_acl)) and new_acl and not is_placeholder(new_acl):
                patched["acl_id"] = new_acl
                changed = True
            if (not cur_name or is_placeholder(cur_name)) and new_name:
                patched["name"] = new_name
                changed = True
            if changed:
                blocks[idx] = patched
            break

    if not found:
        blocks.append(new_block)
        changed = True

    if changed:
        raw["blocks"] = blocks
        atomic_write_json(config_path, raw, mode=0o600)


def validate_config(cfg: dict[str, Any], paths: RuntimePaths | None = None) -> tuple[list[str], list[str]]:
    """Validate configuration schema, placeholders, SSH auth, and security hygiene."""
    errors: list[str] = []
    warnings: list[str] = []

    if isinstance(cfg["target_count"], bool) or cfg["target_count"] < 1:
        errors.append("target_count must be >= 1")
    if cfg["count_mode"] not in VALID_COUNT_MODES:
        errors.append(f"count_mode must be one of {sorted(VALID_COUNT_MODES)}")
    if isinstance(cfg["max_new_vms_per_run"], bool) or cfg["max_new_vms_per_run"] < 0:
        errors.append("max_new_vms_per_run must be >= 0")
    max_rt = cfg["safety"]["max_runtime_sec"]
    if isinstance(max_rt, bool) or not isinstance(max_rt, (int, float)) or not math.isfinite(float(max_rt)) or max_rt < 0:
        errors.append("safety.max_runtime_sec must be a finite number >= 0")
    if isinstance(cfg["disk_size_mb"], bool) or cfg["disk_size_mb"] < 10000:
        errors.append("disk_size_mb must be >= 10000 (10 GB)")
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$", cfg["vm_name_prefix"]):
        errors.append("vm_name_prefix must match ^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$")

    image_id = cfg["image_id"]
    if not image_id or is_placeholder(image_id):
        errors.append("image_id is missing or still a placeholder (run `sniper.py init` or `discover`)")
    elif not RESOURCE_ID_RE.match(image_id):
        errors.append(f"image_id has invalid format: {image_id!r}")

    if not cfg["products"]:
        errors.append("products list cannot be empty")
    else:
        for i, p in enumerate(cfg["products"]):
            if not isinstance(p, dict):
                errors.append(f"products[{i}] must be a JSON object")
                continue
            pid = str(p.get("id") or "").strip()
            pname = str(p.get("name") or "").strip()
            if not pname or not pid or is_placeholder(pid):
                errors.append(f"products[{i}] has missing or placeholder name/id")
            elif not RESOURCE_ID_RE.match(pid):
                errors.append(f"products[{i}].id has invalid format: {pid!r}")

    if not cfg["blocks"] and not cfg["bootstrap"]["auto_discover_blocks"]:
        errors.append("blocks list is empty and bootstrap.auto_discover_blocks is false")
    for i, b in enumerate(cfg["blocks"]):
        if not isinstance(b, dict):
            errors.append(f"blocks[{i}] must be a JSON object")
            continue
        bid = str(b.get("block_id") or "").strip()
        if not bid or is_placeholder(bid):
            errors.append(f"blocks[{i}].block_id is missing or a placeholder")
        elif not RESOURCE_ID_RE.match(bid):
            errors.append(f"blocks[{i}].block_id has invalid format: {bid!r}")

        nid = str(b.get("network_id") or "").strip()
        if not nid or is_placeholder(nid):
            if not cfg["bootstrap"]["auto_bootstrap_network"]:
                errors.append(
                    f"blocks[{i}].network_id is missing/placeholder (set network_id or enable auto_bootstrap_network)"
                )
        elif not RESOURCE_ID_RE.match(nid):
            errors.append(f"blocks[{i}].network_id has invalid format: {nid!r}")

        acl_id = str(b.get("acl_id") or "").strip()
        if acl_id:
            if is_placeholder(acl_id):
                errors.append(f"blocks[{i}].acl_id is still a placeholder")
            elif not RESOURCE_ID_RE.match(acl_id):
                errors.append(f"blocks[{i}].acl_id has invalid format: {acl_id!r}")

    acl_policy = cfg["bootstrap"]["acl_policy"]
    if acl_policy not in VALID_ACL_POLICIES:
        errors.append(f"bootstrap.acl_policy must be one of {sorted(VALID_ACL_POLICIES)}")
    elif acl_policy == "allow_all":
        warnings.append("bootstrap.acl_policy is 'allow_all' (exposes all ports); prefer 'ssh_only' or 'none'.")

    ssh = cfg["ssh"]
    sshd_port = ssh["sshd_port"]
    if isinstance(sshd_port, bool) or not isinstance(sshd_port, int) or not (1 <= sshd_port <= 65535):
        errors.append("ssh.sshd_port must be between 1 and 65535")

    keys, key_errors = load_ssh_authorized_keys(cfg)
    errors.extend(key_errors)

    key_file = (ssh.get("authorized_keys_file") or "").strip()
    if key_file:
        key_path = Path(key_file).expanduser()
        if key_path.exists():
            try:
                kmode = stat.S_IMODE(key_path.stat().st_mode)
                if kmode & 0o022:
                    warnings.append(
                        f"ssh.authorized_keys_file ({key_path}) is writable by group/others ({oct(kmode)}); "
                        f"run `chmod 644 {key_path}` or `chmod 600 {key_path}`."
                    )
            except OSError:
                pass

    pw = ssh["root_password"]
    if pw and any(ch in pw for ch in ("\n", "\r", "\x00")):
        errors.append("ssh.root_password must not contain newline, carriage return, or NUL characters")

    if ssh["configure_ssh"]:
        effective_allow_pw = (not bool(keys)) if ssh["allow_password_auth"] is None else bool(ssh["allow_password_auth"])
        if pw and is_placeholder(pw):
            errors.append("ssh.root_password is still a placeholder")
        if not keys and not pw:
            errors.append(
                "ssh.configure_ssh is true, but neither ssh.authorized_keys nor ssh.root_password is set"
            )
        elif not keys and not effective_allow_pw:
            errors.append(
                "ssh.configure_ssh is true with no SSH keys and ssh.allow_password_auth is false "
                "(this would lock out SSH access; add ssh.authorized_keys or set allow_password_auth to true/null)"
            )
        if not keys and pw and effective_allow_pw:
            warnings.append("No SSH public keys configured; consider adding ssh.authorized_keys and disabling password auth.")
        if effective_allow_pw and pw and len(pw) < 12:
            warnings.append("ssh.root_password is shorter than 12 characters; use a strong password or SSH key auth.")
        if effective_allow_pw and not pw:
            warnings.append("ssh.allow_password_auth is true but no root_password is set.")

    notif = cfg["notifications"]
    webhook_url = notif["webhook_url"]
    if webhook_url:
        wh_err, wh_warn = validate_webhook_url(webhook_url)
        if wh_err:
            errors.append(wh_err)
        if wh_warn:
            warnings.append(wh_warn)

    if notif["include_password"] and ssh["root_password"] and webhook_url:
        warnings.append(
            "notifications.include_password is true with webhook_url configured; set it to false if posting to a shared channel."
        )

    tg_token = notif["telegram_bot_token"]
    tg_chat_id = notif["telegram_chat_id"]
    if bool(tg_token) != bool(tg_chat_id):
        errors.append("Both notifications.telegram_bot_token and notifications.telegram_chat_id must be set together.")
    if tg_token:
        if is_placeholder(tg_token):
            errors.append("notifications.telegram_bot_token is still a placeholder")
        elif not TELEGRAM_BOT_TOKEN_FORMAT_RE.match(tg_token):
            errors.append(
                "notifications.telegram_bot_token has invalid format (expected '<digits>:<token>' with at least 20 token chars)"
            )
    if tg_chat_id:
        if is_placeholder(tg_chat_id):
            errors.append("notifications.telegram_chat_id is still a placeholder")
        elif not TELEGRAM_CHAT_ID_FORMAT_RE.match(tg_chat_id):
            errors.append(
                "notifications.telegram_chat_id has invalid format (expected numeric chat ID or '@channel_name')"
            )
        elif tg_chat_id.startswith("-") and notif["include_password"] and ssh["root_password"]:
            warnings.append(
                "notifications.include_password is true with a Telegram group/channel chat_id; "
                "set include_password to false if this chat is shared."
            )

    # Check EOS_CLIENT_ID / EOS_CLIENT_SECRET environment placeholders
    env_cid = os.environ.get("EOS_CLIENT_ID", "").strip()
    env_csec = os.environ.get("EOS_CLIENT_SECRET", "").strip()
    if env_cid and is_placeholder(env_cid):
        errors.append("EOS_CLIENT_ID is still a placeholder; edit or comment it out in credentials.env")
    if env_csec and is_placeholder(env_csec):
        errors.append("EOS_CLIENT_SECRET is still a placeholder; edit or comment it out in credentials.env")

    if cfg["rate_limit"]["direct_probe_interval_sec"] > 0:
        warnings.append(
            "rate_limit.direct_probe_interval_sec > 0 sends periodic create probes and may increase HTTP 429 rate limits."
        )

    if paths is not None:
        for p in (paths.config_path, paths.env_path, paths.provisioned_path, paths.log_path):
            perm_warn = check_file_permissions(p)
            if perm_warn:
                warnings.append(perm_warn)
        if paths.eosctl_config_dir.exists():
            dir_warn = check_file_permissions(paths.eosctl_config_dir)
            if dir_warn:
                warnings.append(dir_warn)
            try:
                for root, dirs, files in os.walk(paths.eosctl_config_dir, followlinks=False):
                    root_p = Path(root)
                    for dname in dirs:
                        w = check_file_permissions(root_p / dname)
                        if w:
                            warnings.append(w)
                    for fname in files:
                        w = check_file_permissions(root_p / fname)
                        if w:
                            warnings.append(w)
            except OSError:
                pass

    return errors, warnings


def _extract_webhook_secret_tokens(url: str) -> list[str]:
    """Extract token-like components (userinfo, query values, secret path segments) from a webhook URL."""
    tokens: list[str] = []
    if not url:
        return tokens
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return tokens
    if parsed.password:
        tokens.append(parsed.password)
    if parsed.query:
        tokens.append(parsed.query)
        for _k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
            if len(v) >= 6:
                tokens.append(v)
    for seg in (s for s in parsed.path.split("/") if s):
        if len(seg) >= 24 or (len(seg) >= 16 and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg)):
            tokens.append(seg)
    if parsed.scheme and parsed.netloc and parsed.path and parsed.path != "/":
        base_no_query = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if base_no_query != url:
            tokens.append(base_no_query)
    return tokens


def collect_secrets(cfg: dict[str, Any], include_root_password: bool = True) -> list[str]:
    """Gather configured secret values for log/outbound redaction."""
    raw_items: list[str] = []

    if include_root_password:
        pw = cfg.get("ssh", {}).get("root_password", "")
        if isinstance(pw, str) and pw:
            raw_items.append(pw)
            raw_items.append(base64.b64encode(f"root:{pw}\n".encode("utf-8")).decode("ascii"))
            raw_items.append(base64.b64encode(pw.encode("utf-8")).decode("ascii"))

    tg_token = cfg.get("notifications", {}).get("telegram_bot_token", "")
    if isinstance(tg_token, str) and tg_token:
        raw_items.append(tg_token)

    webhook_url = cfg.get("notifications", {}).get("webhook_url", "")
    if isinstance(webhook_url, str) and webhook_url:
        raw_items.append(webhook_url)
        raw_items.extend(_extract_webhook_secret_tokens(webhook_url))

    client_secret = os.environ.get("EOS_CLIENT_SECRET", "")
    if isinstance(client_secret, str) and client_secret:
        raw_items.append(client_secret)

    # Deduplicate and sort longest-first so full URLs/tokens redact before substrings.
    unique = [s for s in dict.fromkeys(raw_items) if s]
    unique.sort(key=len, reverse=True)
    return unique


def redact_text(text: str, secrets: list[str] | None = None) -> str:
    """Mask Telegram bot URLs, Bearer tokens, secret URL params, and configured secrets."""
    if not text:
        return text
    out = TELEGRAM_TOKEN_RE.sub(r"\1***REDACTED***", text)
    out = BEARER_TOKEN_RE.sub(r"\1***REDACTED***", out)
    out = URL_SECRET_QUERY_RE.sub(r"\1***REDACTED***", out)
    ordered = sorted((s for s in (secrets or ()) if s), key=len, reverse=True)
    for secret in ordered:
        if secret in out:
            out = out.replace(secret, "***REDACTED***")
    return out
