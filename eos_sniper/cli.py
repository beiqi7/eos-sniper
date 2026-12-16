"""Command-line interface and lifecycle controller for eos-sniper."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    RuntimePaths,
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


class SecretRedactingFilter(logging.Filter):
    def __init__(self, secrets: list[str]) -> None:
        super().__init__()
        self._secrets = secrets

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


def setup_logging(log_path: Path | None, level: str = "INFO", secrets: list[str] | None = None) -> logging.Logger:
    logger = logging.getLogger("eos-sniper")
    logger.handlers.clear()
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    redact_filter = SecretRedactingFilter(secrets or [])

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    sh.addFilter(redact_filter)
    logger.addHandler(sh)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.addFilter(redact_filter)
        logger.addHandler(fh)

    return logger


def _render_service_unit(paths: RuntimePaths, user: str, service_name: str) -> str:
    repo_root = Path(__file__).resolve().parent.parent
    sniper_entry = repo_root / "sniper.py"
    python_bin = sys.executable or "/usr/bin/python3"
    home_dir = str(Path.home())
    env_file_line = f"EnvironmentFile=-{paths.env_path}"

    return (
        "[Unit]\n"
        f"Description=EOS Cloud VM Sniper & Auto-Provisioner ({service_name})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={user}\n"
        f"WorkingDirectory={paths.workdir}\n"
        f"Environment=HOME={home_dir}\n"
        f"Environment=EOS_SNIPER_HOME={paths.workdir}\n"
        f"Environment=XDG_CONFIG_HOME={paths.eosctl_config_dir}\n"
        "Environment=EOS_NO_TELEMETRY=1\n"
        f"{env_file_line}\n"
        f"ExecStart={python_bin} {sniper_entry} --workdir {paths.workdir} --config {paths.config_path} run\n"
        "Restart=on-failure\n"
        "RestartSec=15\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _cmd_run(args: argparse.Namespace, paths: RuntimePaths) -> int:
    try:
        cfg, clamp_warnings = load_config(paths)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.max_runtime is not None:
        cfg["safety"]["max_runtime_sec"] = float(args.max_runtime)

    errors, warnings = validate_config(cfg, paths=paths)
    all_warnings = clamp_warnings + warnings

    secrets = collect_secrets(cfg)
    log_file = None if (args.no_file_log or args.dry_run) else paths.log_path
    logger = setup_logging(log_file, level=args.log_level, secrets=secrets)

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
    install_signal_handlers(stop_event)

    engine = SniperEngine(
        cfg=cfg,
        paths=paths,
        client=client,
        notifier=notifier,
        store=store,
        dry_run=args.dry_run,
        once=args.once,
        stop_event=stop_event,
    )
    return engine.run()


def _cmd_status(args: argparse.Namespace, paths: RuntimePaths) -> int:
    load_env_file(paths.env_path, override=False)

    print(f"=== eos-sniper v{__version__} ({paths.workdir}) ===")

    # 1. Process lock & pause state
    lock = SingleInstanceLock(paths.lock_path)
    locked = lock.is_locked()
    holder = lock.read_holder() if locked else None
    print(f"Instance lock : {'RUNNING' if locked else 'idle'}" + (f" (pid={holder.get('pid')}, since={holder.get('started_at')})" if holder else ""))
    if paths.pause_path.exists():
        print(f"Pause control : PAUSED ({paths.pause_path.read_text(encoding='utf-8').strip()})")
    else:
        print("Pause control : active (not paused)")

    # 2. systemd service state (if installed)
    if shutil.which("systemctl"):
        unit_file = Path(f"/etc/systemd/system/{args.service_name}.service")
        if unit_file.exists():
            print(f"\n=== systemd ({args.service_name}.service) ===")
            proc = subprocess.run(
                ["systemctl", "status", args.service_name, "--no-pager", "-l"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            lines = (proc.stdout or "").splitlines()[:12]
            print("\n".join(lines))

    # 3. Live block status
    if not args.offline:
        print("\n=== Live EOS Block Status ===")
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        if not client.binary_path():
            print("  (eosctl not installed)")
        else:
            b_res = client.list_blocks()
            if not b_res.ok or not isinstance(b_res.data, list):
                print(f"  (unavailable: {b_res.stderr or b_res.error_kind})")
            else:
                for b in b_res.data:
                    acts = b.get("_actions") or []
                    print(f"  {b.get('name', '?'):<16} arch={b.get('architecture', '?'):<6} vms:_create={'OPEN' if 'vms:_create' in acts else 'closed'}")

    # 4. Provisioned VMs (secrets masked by default)
    print(f"\n=== Provisioned VMs ({paths.provisioned_path}) ===")
    if paths.provisioned_path.exists():
        try:
            data = json.loads(paths.provisioned_path.read_text(encoding="utf-8"))
            vms = data.get("vms") or {}
            if not vms:
                print("  (none)")
            for vm_id, rec in vms.items():
                display = dict(rec)
                if not args.show_secrets and "root_password" in display:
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
            lines = paths.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            print("\n".join(lines[-args.lines:]) or "  (empty)")
        else:
            print("  (no log file yet)")

    return 0


def _cmd_pause(args: argparse.Namespace, paths: RuntimePaths) -> int:
    paths.workdir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {
            "paused_at": datetime.now(timezone.utc).isoformat(),
            "reason": args.reason or "manual pause",
        },
        ensure_ascii=False,
    )
    paths.pause_path.write_text(payload + "\n", encoding="utf-8")
    os.chmod(paths.pause_path, 0o600)
    print(f"Paused eos-sniper in {paths.workdir} ({paths.pause_path}).")
    return 0


def _cmd_resume(_args: argparse.Namespace, paths: RuntimePaths) -> int:
    if paths.pause_path.exists():
        paths.pause_path.unlink()
        print(f"Resumed eos-sniper in {paths.workdir}.")
    else:
        print(f"eos-sniper in {paths.workdir} is not paused.")
    return 0


def _cmd_systemctl(action: str, service_name: str) -> int:
    if not shutil.which("systemctl"):
        print("ERROR: systemctl not found on this host.", file=sys.stderr)
        return 1
    proc = subprocess.run(["systemctl", action, service_name])
    return proc.returncode


def _cmd_logs(args: argparse.Namespace, paths: RuntimePaths) -> int:
    if args.file or not shutil.which("journalctl"):
        if not paths.log_path.exists():
            print(f"No log file at {paths.log_path}")
            return 1
        if args.follow:
            return subprocess.run(["tail", "-n", str(args.lines), "-f", str(paths.log_path)]).returncode
        lines = paths.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(lines[-args.lines:]))
        return 0

    cmd = ["journalctl", "-u", args.service_name, "-n", str(args.lines), "--no-pager"]
    if args.follow:
        cmd.append("-f")
    return subprocess.run(cmd).returncode


def _cmd_install_service(args: argparse.Namespace, paths: RuntimePaths) -> int:
    unit_content = _render_service_unit(paths=paths, user=args.user, service_name=args.service_name)
    unit_path = Path(f"/etc/systemd/system/{args.service_name}.service")

    if args.dry_run:
        print(f"# [DRY-RUN] Would write {unit_path}:\n")
        print(unit_content)
        return 0

    if os.geteuid() != 0:
        print("ERROR: Installing a systemd unit requires root privileges (use sudo or --dry-run).", file=sys.stderr)
        return 1

    unit_path.write_text(unit_content, encoding="utf-8")
    os.chmod(unit_path, 0o644)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    print(f"Installed {unit_path}")

    if args.enable:
        subprocess.run(["systemctl", "enable", args.service_name], check=True)
        print(f"Enabled {args.service_name}.service")
    if args.start:
        subprocess.run(["systemctl", "restart", args.service_name], check=True)
        print(f"Started {args.service_name}.service")
    return 0


def _cmd_uninstall_service(args: argparse.Namespace) -> int:
    unit_path = Path(f"/etc/systemd/system/{args.service_name}.service")
    if os.geteuid() != 0:
        print("ERROR: Removing a systemd unit requires root privileges.", file=sys.stderr)
        return 1
    subprocess.run(["systemctl", "stop", args.service_name], check=False)
    subprocess.run(["systemctl", "disable", args.service_name], check=False)
    if unit_path.exists():
        unit_path.unlink()
        print(f"Removed {unit_path}")
    else:
        print(f"Unit file not found: {unit_path}")
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sniper.py",
        description="EOS Cloud (netcup EOS) VM Sniper & Auto-Provisioner with safety, rate-limit, and lifecycle controls.",
    )
    p.add_argument("--version", action="version", version=f"eos-sniper {__version__}")
    p.add_argument("--workdir", help="Working directory (overrides EOS_SNIPER_HOME)")
    p.add_argument("--config", help="Path to config.json (overrides EOS_SNIPER_CONFIG)")

    sub = p.add_subparsers(dest="command")

    # init
    sp_init = sub.add_parser("init", help="Interactive setup wizard or copy example config templates")
    sp_init.add_argument("--force", action="store_true", help="Overwrite existing config.json")
    sp_init.add_argument("--from-example", action="store_true", help="Copy config.example.json without querying API")

    # discover
    sp_disc = sub.add_parser("discover", help="Inspect live EOS blocks, networks, active products, images, and VMs")
    sp_disc.add_argument("--json", action="store_true", help="Output raw JSON")

    # validate
    sp_val = sub.add_parser("validate", help="Validate config schema, placeholders, file permissions, and optional live IDs")
    sp_val.add_argument("--online", action="store_true", help="Also verify EOS auth and resource IDs online")
    sp_val.add_argument("--fix-perms", action="store_true", help="Automatically chmod sensitive files to 0600/0700")

    # run
    sp_run = sub.add_parser("run", help="Run the sniper loop in foreground")
    sp_run.add_argument("--dry-run", action="store_true", help="Read-only rehearsal mode (ZERO mutating cloud API calls)")
    sp_run.add_argument("--once", action="store_true", help="Run a single poll cycle and exit")
    sp_run.add_argument("--max-runtime", type=float, default=None, help="Override safety.max_runtime_sec for this run")
    sp_run.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    sp_run.add_argument("--no-file-log", action="store_true", help="Do not write to sniper.log")

    # status
    sp_st = sub.add_parser("status", help="Show lock/pause state, systemd status, live blocks, provisioned VMs, and logs")
    sp_st.add_argument("--lines", type=int, default=20, help="Number of recent log lines to show (default: 20)")
    sp_st.add_argument("--show-secrets", action="store_true", help="Reveal stored passwords in provisioned.json if present")
    sp_st.add_argument("--service-name", default="eos-sniper", help="systemd service name (default: eos-sniper)")
    sp_st.add_argument("--offline", action="store_true", help="Skip live eosctl block query")

    # pause / resume
    sp_pause = sub.add_parser("pause", help="Pause a running sniper loop without stopping active VM provisioning")
    sp_pause.add_argument("--reason", default="", help="Optional pause reason recorded in .sniper.paused")
    sub.add_parser("resume", help="Resume a paused sniper loop")

    # systemd controls
    for name, help_text in (
        ("start", "Start the installed systemd service"),
        ("stop", "Stop the installed systemd service"),
        ("restart", "Restart the installed systemd service"),
    ):
        sp_ctl = sub.add_parser(name, help=help_text)
        sp_ctl.add_argument("--service-name", default="eos-sniper")

    sp_logs = sub.add_parser("logs", help="View systemd journal or sniper.log")
    sp_logs.add_argument("--lines", "-n", type=int, default=50)
    sp_logs.add_argument("--follow", "-f", action="store_true")
    sp_logs.add_argument("--service-name", default="eos-sniper")
    sp_logs.add_argument("--file", action="store_true", help="Read sniper.log directly instead of journalctl")

    sp_inst = sub.add_parser("install-service", help="Render and install a systemd service unit")
    sp_inst.add_argument("--service-name", default="eos-sniper")
    sp_inst.add_argument("--user", default="root")
    sp_inst.add_argument("--enable", action="store_true", help="Enable service on boot")
    sp_inst.add_argument("--start", action="store_true", help="Start service immediately")
    sp_inst.add_argument("--dry-run", action="store_true", help="Print rendered systemd unit without installing")

    sp_uninst = sub.add_parser("uninstall-service", help="Stop, disable, and remove the systemd service unit")
    sp_uninst.add_argument("--service-name", default="eos-sniper")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    paths = resolve_paths(workdir=args.workdir, config_path=args.config)

    if args.command == "init":
        load_env_file(paths.env_path, override=False)
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        return run_init_wizard(paths=paths, client=client, force=args.force, from_example=args.from_example)

    if args.command == "discover":
        load_env_file(paths.env_path, override=False)
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        return run_discover(client=client, as_json=args.json)

    if args.command == "validate":
        load_env_file(paths.env_path, override=False)
        client = EosctlClient(eosctl_config_dir=paths.eosctl_config_dir)
        return run_validate(paths=paths, client=client, online=args.online, fix_perms=args.fix_perms)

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
