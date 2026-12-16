"""Command-line interface and lifecycle controller for eos-sniper."""

from __future__ import annotations

import argparse
from collections import deque
import json
import logging
import math
import os
import pwd
import re
import shutil
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from . import config as _config_mod
from .config import (
    RuntimePaths,
    atomic_write_json,
    collect_secrets,
    load_config,
    load_env_file,
    redact_text,
    resolve_paths,
    validate_config,
)
from .engine import SingleInstanceLock, SniperEngine, install_signal_handlers
from .eosctl import EosctlClient
from .notifier import Notifier
from .provisioner import StateStore
from .wizard import run_discover, run_init_wizard, run_validate

SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
STANDARD_BIN_DIRS = ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin", "/usr/local/sbin")
_FALLBACK_SECRET_ENV_KEYS = (
    "EOS_SNIPER_ROOT_PASSWORD",
    "EOS_SNIPER_SSH_PUBLIC_KEYS",
    "EOS_SNIPER_TELEGRAM_BOT_TOKEN",
    "EOS_SNIPER_TELEGRAM_CHAT_ID",
    "EOS_SNIPER_WEBHOOK_URL",
)


def _safe_child_env() -> dict[str, str]:
    """Return an environment dict stripped of EOS_SNIPER_* secrets for child processes."""
    filter_fn = getattr(_config_mod, "filter_child_env", None)
    if callable(filter_fn):
        return filter_fn(dict(os.environ))
    env = os.environ.copy()
    for key in _FALLBACK_SECRET_ENV_KEYS:
        env.pop(key, None)
    return env


def _normalize_service_name(raw_name: str) -> str:
    name = (raw_name or "").strip()
    if name.endswith(".service"):
        name = name[: -len(".service")]
    if not name or ".." in name or "/" in name or "\\" in name or not SERVICE_NAME_RE.match(name):
        raise ValueError(
            f"Invalid --service-name {raw_name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._@-]{{0,63}}$ without '..' or '/'."
        )
    return name


def _validate_service_user(user: str, dry_run: bool = False) -> tuple[str, str | None]:
    if not user or any(ch in user for ch in ("\n", "\r", "\x00", " ", "\t")):
        raise ValueError(f"Invalid --user value: {user!r}")
    try:
        pw = pwd.getpwnam(user)
        return user, pw.pw_dir
    except KeyError:
        if dry_run:
            return user, None
        raise ValueError(f"System user does not exist: {user!r}")


def _systemd_escape_specifiers(value: str) -> str:
    if any(ch in value for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Unsupported control character in systemd unit value: {value!r}")
    return value.replace("%", "%%")


def _systemd_quote(value: str) -> str:
    escaped = _systemd_escape_specifiers(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _systemd_unit_exists(service_name: str) -> bool:
    return any(
        (Path(unit_dir) / f"{service_name}.service").exists()
        for unit_dir in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")
    )


def _read_tail_lines(path: Path, max_lines: int) -> list[str]:
    if max_lines <= 0:
        return []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        tail = deque(fh, maxlen=max_lines)
    return [line.rstrip("\r\n") for line in tail]


class SecretRedactingFilter(logging.Filter):
    def __init__(self, secrets: list[str]) -> None:
        super().__init__()
        self._secrets = list(secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg, self._secrets)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_text(a, self._secrets) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (redact_text(v, self._secrets) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }
        return True


class SecretRedactingFormatter(logging.Formatter):
    """Formatter that redacts secrets across formatted messages, non-str args, and tracebacks."""

    def __init__(self, fmt: str, datefmt: str | None = None, secrets: list[str] | None = None) -> None:
        super().__init__(fmt, datefmt=datefmt)
        self._secrets = list(secrets or [])

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_text(rendered, self._secrets)


class SecureFileHandler(logging.FileHandler):
    """FileHandler that creates/opens log files with 0600 permissions and O_NOFOLLOW."""

    def _open(self) -> Any:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.baseFilename, flags, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return os.fdopen(
                fd,
                self.mode,
                encoding=self.encoding,
                errors=getattr(self, "errors", None),
            )
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise


def setup_logging(log_path: Path | None, level: str = "INFO", secrets: list[str] | None = None) -> logging.Logger:
    logger = logging.getLogger("eos-sniper")
    logger.handlers.clear()
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    secret_list = list(secrets or [])
    fmt = SecretRedactingFormatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        secrets=secret_list,
    )
    redact_filter = SecretRedactingFilter(secret_list)

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    sh.addFilter(redact_filter)
    logger.addHandler(sh)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = SecureFileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.addFilter(redact_filter)
        logger.addHandler(fh)

    return logger


def _render_service_unit(
    paths: RuntimePaths,
    user: str,
    service_name: str,
    dry_run: bool = False,
) -> str:
    clean_service = _normalize_service_name(service_name)
    clean_user, user_home = _validate_service_user(user, dry_run=dry_run)

    repo_root = Path(__file__).resolve().parent.parent
    sniper_entry = repo_root / "sniper.py"
    python_bin = sys.executable or "/usr/bin/python3"

    workdir_str = str(paths.workdir)
    config_str = str(paths.config_path)
    env_path_str = str(paths.env_path)
    eosctl_dir_str = str(paths.eosctl_config_dir)

    env_lines: list[str] = []
    if user_home:
        env_lines.append(f"Environment={_systemd_quote(f'HOME={user_home}')}")
    env_lines.append(f"Environment={_systemd_quote(f'EOS_SNIPER_HOME={workdir_str}')}")
    env_lines.append(f"Environment={_systemd_quote(f'XDG_CONFIG_HOME={eosctl_dir_str}')}")
    env_lines.append("Environment=EOS_NO_TELEMETRY=1")

    eosctl_bin = os.environ.get("EOS_SNIPER_EOSCTL_BIN", "eosctl")
    resolved_eosctl = shutil.which(eosctl_bin)
    if resolved_eosctl:
        eosctl_parent = str(Path(resolved_eosctl).resolve().parent)
        if eosctl_parent not in STANDARD_BIN_DIRS:
            env_lines.append(f"Environment={_systemd_quote(f'EOS_SNIPER_EOSCTL_BIN={resolved_eosctl}')}")

    exec_start = (
        f"{_systemd_quote(python_bin)} {_systemd_quote(str(sniper_entry))} "
        f"--workdir {_systemd_quote(workdir_str)} --config {_systemd_quote(config_str)} run"
    )
    env_block = "\n".join(env_lines)
    exit_auth_error = int(getattr(sys.modules.get("eos_sniper.engine"), "EXIT_AUTH_ERROR", 4))

    return (
        "[Unit]\n"
        f"Description=EOS Cloud VM Sniper & Auto-Provisioner ({_systemd_escape_specifiers(clean_service)})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={clean_user}\n"
        f"WorkingDirectory={_systemd_escape_specifiers(workdir_str)}\n"
        f"{env_block}\n"
        f"EnvironmentFile=-{_systemd_escape_specifiers(env_path_str)}\n"
        f"ExecStart={exec_start}\n"
        "UMask=0077\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "Restart=on-failure\n"
        "RestartSec=15\n"
        f"RestartPreventExitStatus={exit_auth_error}\n"
        "TimeoutStopSec=180\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _cmd_run(args: argparse.Namespace, paths: RuntimePaths) -> int:
    if args.max_runtime is not None:
        max_rt = float(args.max_runtime)
        if not math.isfinite(max_rt) or max_rt < 0:
            print("ERROR: --max-runtime must be a finite number >= 0.", file=sys.stderr)
            return 1
    else:
        max_rt = None

    try:
        cfg, clamp_warnings = load_config(paths)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if max_rt is not None:
        cfg["safety"]["max_runtime_sec"] = max_rt

    errors, warnings = validate_config(cfg, paths=paths)
    all_warnings = clamp_warnings + warnings

    secrets = collect_secrets(cfg)
    log_file = None if (args.no_file_log or args.dry_run) else paths.log_path
    try:
        logger = setup_logging(log_file, level=args.log_level, secrets=secrets)
    except OSError as exc:
        print(f"ERROR: Failed to initialize log file {log_file}: {exc}", file=sys.stderr)
        return 1

    for w in all_warnings:
        logger.warning("Config warning: %s", w)
    if errors:
        for e in errors:
            logger.error("Config error: %s", e)
        logger.error("Fix configuration errors before running (hint: run `sniper.py validate`).")
        return 1

    client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir, dry_run=args.dry_run)
    notifier = Notifier(cfg=cfg, dry_run=args.dry_run)
    store = StateStore(paths.provisioned_path)
    stop_event = threading.Event()
    force_stop_event = threading.Event()
    install_signal_handlers(stop_event, force_stop_event)

    engine = SniperEngine(
        cfg=cfg,
        paths=paths,
        client=client,
        notifier=notifier,
        store=store,
        dry_run=args.dry_run,
        once=args.once,
        stop_event=stop_event,
        force_stop_event=force_stop_event,
    )
    return engine.run()


def _cmd_status(args: argparse.Namespace, paths: RuntimePaths) -> int:
    try:
        service_name = _normalize_service_name(args.service_name)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    load_env_file(paths.env_path, override=False)
    env_secrets = [s for s in (os.environ.get("EOS_CLIENT_SECRET", ""),) if s]

    print(f"=== eos-sniper v{__version__} ({paths.workdir}) ===")

    # 1. Process lock & pause state
    lock = SingleInstanceLock(paths.lock_path)
    locked = lock.is_locked()
    if locked is None:
        lock_state = "UNKNOWN (permission denied)"
        holder = None
    elif locked:
        lock_state = "RUNNING"
        holder = lock.read_holder()
    else:
        lock_state = "idle"
        holder = None

    holder_info = ""
    if isinstance(holder, dict):
        holder_info = f" (pid={holder.get('pid')}, since={holder.get('started_at')})"
    print(f"Instance lock : {lock_state}{holder_info}")

    if paths.pause_path.exists():
        try:
            pause_text = paths.pause_path.read_text(encoding="utf-8", errors="replace").strip()
            print(f"Pause control : PAUSED ({pause_text})")
        except FileNotFoundError:
            print("Pause control : active (not paused)")
        except OSError as exc:
            print(f"Pause control : PAUSED (unreadable: {exc})")
    else:
        print("Pause control : active (not paused)")

    # 2. systemd service state (if installed)
    if shutil.which("systemctl") and _systemd_unit_exists(service_name):
        print(f"\n=== systemd ({service_name}.service) ===")
        try:
            proc = subprocess.run(
                ["systemctl", "status", service_name, "--no-pager", "-l"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=_safe_child_env(),
            )
            lines = (proc.stdout or "").splitlines()[:12]
            print("\n".join(lines))
        except OSError as exc:
            print(f"  (failed to invoke systemctl: {exc})")

    # 3. Live block status
    if not args.offline:
        print("\n=== Live EOS Block Status ===")
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        if not client.binary_path():
            print("  (eosctl not installed)")
        else:
            b_res = client.list_blocks()
            if not b_res.ok or not isinstance(b_res.data, list):
                err_msg = redact_text(b_res.stderr or str(b_res.error_kind or "error"), env_secrets)
                print(f"  (unavailable: {err_msg})")
            else:
                for b in b_res.data:
                    if not isinstance(b, dict):
                        continue
                    acts = b.get("_actions") or []
                    bname = str(b.get("name") or "?")
                    barch = str(b.get("architecture") or "?")
                    print(f"  {bname:<16} arch={barch:<6} vms:_create={'OPEN' if 'vms:_create' in acts else 'closed'}")

    # 4. Provisioned VMs (secrets masked by default)
    print(f"\n=== Provisioned VMs ({paths.provisioned_path}) ===")
    if paths.provisioned_path.exists():
        try:
            data = json.loads(paths.provisioned_path.read_text(encoding="utf-8"))
            vms = data.get("vms") if isinstance(data, dict) else None
            if not isinstance(vms, dict) or not vms:
                print("  (none)")
            else:
                for vm_id, rec in vms.items():
                    display = dict(rec) if isinstance(rec, dict) else rec
                    if isinstance(display, dict) and not args.show_secrets and "root_password" in display:
                        display["root_password"] = "***MASKED*** (pass --show-secrets to reveal)"
                    print(json.dumps({vm_id: display}, indent=2, ensure_ascii=False))
        except Exception as exc:
            print(f"  (failed to read state: {exc})")
    else:
        print("  (none yet)")

    # 5. Recent log lines
    if args.lines > 0:
        print(f"\n=== Recent Log ({paths.log_path}, last {args.lines} lines) ===")
        if paths.log_path.exists():
            try:
                lines = _read_tail_lines(paths.log_path, args.lines)
                print("\n".join(lines) or "  (empty)")
            except OSError as exc:
                print(f"  (failed to read log: {exc})")
        else:
            print("  (no log file yet)")

    return 0


def _cmd_pause(args: argparse.Namespace, paths: RuntimePaths) -> int:
    payload = {
        "paused_at": datetime.now(timezone.utc).isoformat(),
        "reason": args.reason or "manual pause",
    }
    try:
        paths.workdir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(paths.pause_path, payload, mode=0o600)
    except OSError as exc:
        print(f"ERROR: Failed to write pause file {paths.pause_path}: {exc}", file=sys.stderr)
        return 1
    print(f"Paused eos-sniper in {paths.workdir} ({paths.pause_path}).")
    return 0


def _cmd_resume(_args: argparse.Namespace, paths: RuntimePaths) -> int:
    try:
        paths.pause_path.unlink()
        print(f"Resumed eos-sniper in {paths.workdir}.")
    except FileNotFoundError:
        print(f"eos-sniper in {paths.workdir} is not paused.")
    except OSError as exc:
        print(f"ERROR: Failed to remove pause file {paths.pause_path}: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_systemctl(action: str, raw_service_name: str) -> int:
    try:
        service_name = _normalize_service_name(raw_service_name)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if not shutil.which("systemctl"):
        print("ERROR: systemctl not found on this host.", file=sys.stderr)
        return 1
    try:
        proc = subprocess.run(["systemctl", action, service_name], env=_safe_child_env())
    except OSError as exc:
        print(f"ERROR: Failed to run systemctl {action}: {exc}", file=sys.stderr)
        return 1
    return proc.returncode


def _cmd_logs(args: argparse.Namespace, paths: RuntimePaths) -> int:
    if args.lines < 0:
        print("ERROR: --lines must be >= 0.", file=sys.stderr)
        return 1
    try:
        service_name = _normalize_service_name(args.service_name)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    has_journalctl = bool(shutil.which("journalctl"))
    unit_installed = _systemd_unit_exists(service_name)
    use_file = args.file or not has_journalctl or not unit_installed

    if use_file:
        if not paths.log_path.exists():
            if not args.file and has_journalctl and not unit_installed:
                print(f"No systemd unit installed for {service_name} and no log file at {paths.log_path}", file=sys.stderr)
            else:
                print(f"No log file at {paths.log_path}", file=sys.stderr)
            return 1
        if args.follow:
            if not shutil.which("tail"):
                print("ERROR: `tail` binary not found in PATH; cannot follow log file.", file=sys.stderr)
                return 1
            try:
                return subprocess.run(
                    ["tail", "-n", str(args.lines), "-f", str(paths.log_path)],
                    env=_safe_child_env(),
                ).returncode
            except KeyboardInterrupt:
                return 0
            except OSError as exc:
                print(f"ERROR: Failed to run tail: {exc}", file=sys.stderr)
                return 1
        if args.lines == 0:
            return 0
        try:
            lines = _read_tail_lines(paths.log_path, args.lines)
        except OSError as exc:
            print(f"ERROR: Failed to read log file {paths.log_path}: {exc}", file=sys.stderr)
            return 1
        if lines:
            print("\n".join(lines))
        return 0

    cmd = ["journalctl", "-u", service_name, "-n", str(args.lines), "--no-pager"]
    if args.follow:
        cmd.append("-f")
    try:
        return subprocess.run(cmd, env=_safe_child_env()).returncode
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"ERROR: Failed to run journalctl: {exc}", file=sys.stderr)
        return 1


def _cmd_install_service(args: argparse.Namespace, paths: RuntimePaths) -> int:
    try:
        service_name = _normalize_service_name(args.service_name)
        unit_content = _render_service_unit(
            paths=paths,
            user=args.user,
            service_name=service_name,
            dry_run=args.dry_run,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    unit_path = Path(f"/etc/systemd/system/{service_name}.service")

    if args.dry_run:
        print(f"# [DRY-RUN] Would write {unit_path}:\n")
        print(unit_content)
        return 0

    if os.geteuid() != 0:
        print("ERROR: Installing a systemd unit requires root privileges (use sudo or --dry-run).", file=sys.stderr)
        return 1

    if not shutil.which("systemctl") or not unit_path.parent.is_dir():
        print("ERROR: systemd / systemctl is not available on this host.", file=sys.stderr)
        return 1

    child_env = _safe_child_env()
    try:
        unit_path.write_text(unit_content, encoding="utf-8")
        os.chmod(unit_path, 0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True, env=child_env)
        print(f"Installed {unit_path}")

        if args.enable:
            subprocess.run(["systemctl", "enable", service_name], check=True, env=child_env)
            print(f"Enabled {service_name}.service")
        if args.start:
            subprocess.run(["systemctl", "restart", service_name], check=True, env=child_env)
            print(f"Started {service_name}.service")
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: systemctl command failed (exit {exc.returncode}): {' '.join(exc.cmd)}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"ERROR: Failed to install systemd service {unit_path}: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_uninstall_service(args: argparse.Namespace) -> int:
    try:
        service_name = _normalize_service_name(args.service_name)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    unit_path = Path(f"/etc/systemd/system/{service_name}.service")
    if os.geteuid() != 0:
        print("ERROR: Removing a systemd unit requires root privileges.", file=sys.stderr)
        return 1

    if not shutil.which("systemctl"):
        print("ERROR: systemctl not found on this host.", file=sys.stderr)
        return 1

    child_env = _safe_child_env()
    try:
        subprocess.run(["systemctl", "stop", service_name], check=False, env=child_env)
        subprocess.run(["systemctl", "disable", service_name], check=False, env=child_env)
        if unit_path.exists():
            unit_path.unlink()
            print(f"Removed {unit_path}")
        else:
            print(f"Unit file not found: {unit_path}")
        subprocess.run(["systemctl", "daemon-reload"], check=False, env=child_env)
    except OSError as exc:
        print(f"ERROR: Failed to uninstall systemd service {unit_path}: {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workdir", default=argparse.SUPPRESS, help="Working directory (overrides EOS_SNIPER_HOME)")
    common.add_argument("--config", default=argparse.SUPPRESS, help="Path to config.json (overrides EOS_SNIPER_CONFIG)")

    p = argparse.ArgumentParser(
        prog="sniper.py",
        parents=[common],
        description="EOS Cloud (netcup EOS) VM Sniper & Auto-Provisioner with safety, rate-limit, and lifecycle controls.",
    )
    p.add_argument("--version", action="version", version=f"eos-sniper {__version__}")

    sub = p.add_subparsers(dest="command")

    # init
    sp_init = sub.add_parser("init", parents=[common], help="Interactive setup wizard or copy example config templates")
    sp_init.add_argument("--force", action="store_true", help="Overwrite existing config.json")
    sp_init.add_argument("--from-example", action="store_true", help="Copy config.example.json without querying API")

    # discover
    sp_disc = sub.add_parser(
        "discover", parents=[common], help="Inspect live EOS blocks, networks, active products, images, and VMs"
    )
    sp_disc.add_argument("--json", action="store_true", help="Output raw JSON")

    # validate
    sp_val = sub.add_parser(
        "validate",
        parents=[common],
        help="Validate config schema, placeholders, file permissions, and optional live IDs",
    )
    sp_val.add_argument("--online", action="store_true", help="Also verify EOS auth and resource IDs online")
    sp_val.add_argument("--fix-perms", action="store_true", help="Automatically chmod sensitive files to 0600/0700")

    # run
    sp_run = sub.add_parser("run", parents=[common], help="Run the sniper loop in foreground")
    sp_run.add_argument("--dry-run", action="store_true", help="Read-only rehearsal mode (ZERO mutating cloud API calls)")
    sp_run.add_argument("--once", action="store_true", help="Run a single poll cycle and exit")
    sp_run.add_argument("--max-runtime", type=float, default=None, help="Override safety.max_runtime_sec for this run")
    sp_run.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    sp_run.add_argument("--no-file-log", action="store_true", help="Do not write to sniper.log")

    # status
    sp_st = sub.add_parser(
        "status",
        parents=[common],
        help="Show lock/pause state, systemd status, live blocks, provisioned VMs, and logs",
    )
    sp_st.add_argument("--lines", type=int, default=20, help="Number of recent log lines to show (default: 20)")
    sp_st.add_argument("--show-secrets", action="store_true", help="Reveal stored passwords in provisioned.json if present")
    sp_st.add_argument("--service-name", default="eos-sniper", help="systemd service name (default: eos-sniper)")
    sp_st.add_argument("--offline", action="store_true", help="Skip live eosctl block query")

    # pause / resume
    sp_pause = sub.add_parser(
        "pause",
        parents=[common],
        help="Pause a running sniper loop without stopping active VM provisioning",
    )
    sp_pause.add_argument("--reason", default="", help="Optional pause reason recorded in .sniper.paused")
    sub.add_parser("resume", parents=[common], help="Resume a paused sniper loop")

    # systemd controls
    for name, help_text in (
        ("start", "Start the installed systemd service"),
        ("stop", "Stop the installed systemd service"),
        ("restart", "Restart the installed systemd service"),
    ):
        sp_ctl = sub.add_parser(name, parents=[common], help=help_text)
        sp_ctl.add_argument("--service-name", default="eos-sniper")

    sp_logs = sub.add_parser("logs", parents=[common], help="View systemd journal or sniper.log")
    sp_logs.add_argument("--lines", "-n", type=int, default=50)
    sp_logs.add_argument("--follow", "-f", action="store_true")
    sp_logs.add_argument("--service-name", default="eos-sniper")
    sp_logs.add_argument("--file", action="store_true", help="Read sniper.log directly instead of journalctl")

    sp_inst = sub.add_parser("install-service", parents=[common], help="Render and install a systemd service unit")
    sp_inst.add_argument("--service-name", default="eos-sniper")
    sp_inst.add_argument("--user", default="root")
    sp_inst.add_argument("--enable", action="store_true", help="Enable service on boot")
    sp_inst.add_argument("--start", action="store_true", help="Start service immediately")
    sp_inst.add_argument("--dry-run", action="store_true", help="Print rendered systemd unit without installing")

    sp_uninst = sub.add_parser(
        "uninstall-service", parents=[common], help="Stop, disable, and remove the systemd service unit"
    )
    sp_uninst.add_argument("--service-name", default="eos-sniper")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    paths = resolve_paths(
        workdir=getattr(args, "workdir", None),
        config_path=getattr(args, "config", None),
    )

    if args.command == "init":
        load_env_file(paths.env_path, override=False)
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        return run_init_wizard(paths=paths, client=client, force=args.force, from_example=args.from_example)

    if args.command == "discover":
        load_env_file(paths.env_path, override=False)
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        return run_discover(client=client, as_json=args.json)

    if args.command == "validate":
        return run_validate(paths=paths, client=None, online=args.online, fix_perms=args.fix_perms)

    if args.command == "run":
        return _cmd_run(args, paths)

    if args.command == "status":
        return _cmd_status(args, paths)

    if args.command == "pause":
        return _cmd_pause(args, paths)

    if args.command == "resume":
        return _cmd_resume(args, paths)

    if args.command in ("start", "stop", "restart"):
        return _cmd_systemctl(args.command, args.service_name)

    if args.command == "logs":
        return _cmd_logs(args, paths)

    if args.command == "install-service":
        return _cmd_install_service(args, paths)

    if args.command == "uninstall-service":
        return _cmd_uninstall_service(args)

    parser.print_help()
    return 1
