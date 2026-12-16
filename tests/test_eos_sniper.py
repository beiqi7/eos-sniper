"""Comprehensive unit & regression tests for eos-sniper security, engine, provisioner, CLI, and wizard."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from eos_sniper.cli import (
    SecretRedactingFormatter,
    _normalize_service_name,
    _render_service_unit,
    main as cli_main,
    setup_logging,
)
from eos_sniper.config import (
    MIN_DIRECT_PROBE_INTERVAL_SEC,
    MIN_POLL_INTERVAL_SEC,
    append_block_to_config_file,
    apply_env_overrides,
    collect_secrets,
    enforce_safety_bounds,
    filter_child_env,
    load_config,
    load_env_file,
    load_json_strict,
    normalize_config,
    redact_text,
    resolve_paths,
    validate_config,
    validate_ssh_public_key,
    validate_webhook_url,
)
from eos_sniper.engine import EXIT_AUTH_ERROR, SingleInstanceLock, SniperEngine
from eos_sniper.eosctl import EosctlClient, EosctlResult, classify_error
from eos_sniper.notifier import Notifier
from eos_sniper.provisioner import (
    StateStore,
    attach_dedicated_ip,
    build_ssh_setup_script,
    provision_vm,
)
from eos_sniper.wizard import run_discover, run_init_wizard, run_validate

# Synthetically generated valid OpenSSH ed25519 base64 key blob for unit tests only.
VALID_TEST_ED25519_KEY = (
    "ssh-ed25519 "
    + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"T" * 32).decode("ascii")
    + " user@test"
)
VALID_TEST_TG_TOKEN = "123456:FAKE_TOKEN_0123456789abcdef"


class FakeEosctlClient(EosctlClient):
    """In-memory mock client that records all calls and simulates EOS API scenarios."""

    def __init__(self, tmpdir: Path, dry_run: bool = False) -> None:
        super().__init__(eosctl_config_dir=tmpdir / "eosctl-config", dry_run=dry_run)
        self.mutating_calls: list[list[str]] = []
        self.readonly_calls: list[list[str]] = []
        self.blocks_queue: list[EosctlResult] = []
        self.vms_data: list[dict[str, Any]] = []
        self.vms_queue: list[EosctlResult] = []
        self.products_data: list[dict[str, Any]] = []
        self.images_data: list[dict[str, Any]] = []
        self.networks_data: list[dict[str, Any]] = []
        self.acl_rules_data: list[dict[str, Any]] = []
        self.public_ips_data: list[dict[str, Any]] = []
        self.create_vm_results: list[EosctlResult] = []
        self.create_net_results: list[EosctlResult] = []
        self.get_net_results: list[EosctlResult] = []
        self.get_vm_results: list[EosctlResult] = []
        self.create_ip_results: list[EosctlResult] = []
        self.get_ip_results: list[EosctlResult] = []
        self.attach_ip_results: list[EosctlResult] = []
        self.vm_exec_results: list[EosctlResult] = []
        self.networks_ok: bool = True
        self.products_ok: bool = True
        self.images_ok: bool = True
        self.acl_rules_ok: bool = True
        self._bin_path: str | None = "/usr/bin/fake-eosctl"

    def binary_path(self) -> str | None:
        return self._bin_path

    def version(self) -> EosctlResult:
        return EosctlResult(0, None, "1.0.0", "")

    def run_readonly(self, args: list[str], timeout: int = 45) -> EosctlResult:
        self.readonly_calls.append(list(args))
        if args[:3] == ["compute", "vm", "list"]:
            if self.vms_queue:
                return self.vms_queue.pop(0)
            return EosctlResult(0, list(self.vms_data), "", "")
        if args[:3] == ["compute", "vm", "get"]:
            if self.get_vm_results:
                return self.get_vm_results.pop(0)
            return EosctlResult(
                0,
                {"id": args[3], "status": "ready", "power_state": "started", "agent_ready": True, "ipv4": "10.0.0.2"},
                "",
                "",
            )
        if args[:3] == ["compute", "block", "list"]:
            if self.blocks_queue:
                return self.blocks_queue.pop(0)
            return EosctlResult(0, [], "", "")
        if args[:4] == ["compute", "product", "vm", "list"]:
            if not self.products_ok:
                return EosctlResult(1, None, "", "product list error", error_kind="timeout")
            return EosctlResult(0, list(self.products_data), "", "")
        if args[:4] == ["compute", "vm", "image", "list"]:
            if not self.images_ok:
                return EosctlResult(1, None, "", "image list error", error_kind="timeout")
            return EosctlResult(0, list(self.images_data), "", "")
        if args[:3] == ["compute", "network", "list"]:
            if not self.networks_ok:
                return EosctlResult(1, None, "", "network list error", error_kind="timeout")
            return EosctlResult(0, list(self.networks_data), "", "")
        if args[:3] == ["compute", "network", "get"]:
            if self.get_net_results:
                return self.get_net_results.pop(0)
            return EosctlResult(
                0,
                {"id": args[3], "status": "ready", "acl_ids": ["acl-auto-1"]},
                "",
                "",
            )
        if args[:5] == ["compute", "network", "acl", "rule", "list"]:
            if not self.acl_rules_ok:
                return EosctlResult(1, None, "", "acl list error", error_kind="unknown")
            return EosctlResult(0, list(self.acl_rules_data), "", "")
        if args[:4] == ["compute", "network", "public-ip", "list"]:
            return EosctlResult(0, list(self.public_ips_data), "", "")
        if args[:4] == ["compute", "network", "public-ip", "get"]:
            if self.get_ip_results:
                return self.get_ip_results.pop(0)
            return EosctlResult(0, {"id": args[3], "ip": "203.0.113.10", "status": "ready", "vm_id": None}, "", "")
        return EosctlResult(0, [], "", "")

    def run_mutating(
        self,
        args: list[str],
        timeout: int = 60,
        description: str = "",
        dry_run_data: Any = None,
    ) -> EosctlResult:
        if self.dry_run:
            return EosctlResult(0, dry_run_data, "", "", dry_run=True)
        self.mutating_calls.append(list(args))
        if args[:3] == ["compute", "vm", "create"] and self.create_vm_results:
            return self.create_vm_results.pop(0)
        if args[:3] == ["compute", "network", "create"]:
            if self.create_net_results:
                return self.create_net_results.pop(0)
            return EosctlResult(
                0,
                {"id": "net-auto-1", "name": "net-auto", "status": "ready", "acl_ids": ["acl-auto-1"]},
                "",
                "",
            )
        if args[:4] == ["compute", "network", "public-ip", "create"]:
            if self.create_ip_results:
                return self.create_ip_results.pop(0)
            family = int(args[args.index("-F") + 1]) if "-F" in args else 4
            return EosctlResult(
                0,
                {
                    "id": f"ip-v{family}-1",
                    "ip": "203.0.113.42" if family == 4 else "2001:db8::42",
                    "status": "ready",
                },
                "",
                "",
            )
        if args[:4] == ["compute", "network", "public-ip", "attach-vm"]:
            if self.attach_ip_results:
                return self.attach_ip_results.pop(0)
            return EosctlResult(0, {"ok": True}, "", "")
        if args[:3] == ["compute", "vm", "exec"]:
            if self.vm_exec_results:
                return self.vm_exec_results.pop(0)
            return EosctlResult(0, "active", "active", "")
        return EosctlResult(0, dry_run_data or {"id": "vm-1", "name": "eos-vm-1"}, "", "")


class FakeNotifier(Notifier):
    def __init__(self, cfg: dict[str, Any], dry_run: bool = False) -> None:
        super().__init__(cfg, dry_run=dry_run)
        self.messages: list[str] = []

    def send(self, text: str, force: bool = False) -> None:
        if not self.dry_run or force:
            self.messages.append(redact_text(text, self._outbound_secrets))


def make_valid_config() -> dict[str, Any]:
    return normalize_config(
        {
            "target_count": 2,
            "count_mode": "total",
            "max_new_vms_per_run": 2,
            "vm_name_prefix": "eos-test",
            "disk_size_mb": 100000,
            "image_id": "11111111-1111-1111-1111-111111111111",
            "image_name": "Debian 13",
            "products": [
                {"name": "M8-32", "id": "22222222-2222-2222-2222-222222222222", "ram_gb": 32},
                {"name": "S8-16", "id": "33333333-3333-3333-3333-333333333333", "ram_gb": 16},
            ],
            "blocks": [
                {
                    "name": "at-vie1-db",
                    "block_id": "44444444-4444-4444-4444-444444444444",
                    "network_id": "55555555-5555-5555-5555-555555555555",
                    "acl_id": "66666666-6666-6666-6666-666666666666",
                }
            ],
            "rate_limit": {
                "poll_interval_sec": 1.5,
                "jitter_ratio": 0.0,
                "direct_probe_interval_sec": 0.0,
                "max_backoff_sec": 10.0,
                "create_cooldown_sec": 0.5,
                "max_create_attempts_per_cycle": 3,
                "product_unavailable_cooldown_sec": 1800.0,
            },
            "ssh": {
                "configure_ssh": True,
                "authorized_keys": [VALID_TEST_ED25519_KEY],
                "root_password": "",
                "allow_password_auth": False,
                "sshd_port": 22,
            },
            "notifications": {
                "include_password": True,
                "notify_on_start": False,
                "notify_on_stop": True,
            },
        }
    )


class TestSecurityAndConfig(unittest.TestCase):
    def test_ssh_setup_script_is_injection_safe_and_posix_valid(self) -> None:
        evil_pw = "abc'def\"$(id)`whoami`; rm -rf / #"
        script = build_ssh_setup_script(
            authorized_keys=[VALID_TEST_ED25519_KEY],
            root_password=evil_pw,
            allow_password_auth=False,
            sshd_port=2222,
        )
        self.assertNotIn("rm -rf", script)
        self.assertNotIn("$(id)", script)
        self.assertNotIn("`whoami`", script)
        expected_b64 = base64.b64encode(f"root:{evil_pw}\n".encode("utf-8")).decode("ascii")
        self.assertIn(expected_b64, script)
        self.assertIn("umask 077", script)
        self.assertIn("/etc/ssh/sshd_config.d/00-eos-sniper.conf", script)
        self.assertIn("Include /etc/ssh/sshd_config.d/*.conf", script)
        self.assertIn("PermitRootLogin prohibit-password", script)
        self.assertIn("PasswordAuthentication no", script)
        self.assertIn("Port 2222", script)
        self.assertIn("sshd -t", script)
        self.assertIn("ssh.socket.d/00-eos-sniper.conf", script)

        # Verify POSIX sh syntax cleanly
        chk = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        # Reject newline / NUL in root_password and bool sshd_port
        with self.assertRaises(ValueError):
            build_ssh_setup_script([], "good\nattacker:pw", True, 22)
        with self.assertRaises(ValueError):
            build_ssh_setup_script([], "good\x00pw", True, 22)
        with self.assertRaises(ValueError):
            build_ssh_setup_script([], "good", True, True)  # type: ignore[arg-type]

    def test_rate_limit_floor_and_strict_json_enforcement(self) -> None:
        cfg = make_valid_config()
        cfg["rate_limit"]["poll_interval_sec"] = 0.1
        cfg["rate_limit"]["direct_probe_interval_sec"] = 5.0
        cfg["rate_limit"]["jitter_ratio"] = 0.99
        cfg["rate_limit"]["max_backoff_sec"] = float("nan")
        warnings = enforce_safety_bounds(cfg)
        self.assertEqual(cfg["rate_limit"]["poll_interval_sec"], MIN_POLL_INTERVAL_SEC)
        self.assertEqual(cfg["rate_limit"]["direct_probe_interval_sec"], MIN_DIRECT_PROBE_INTERVAL_SEC)
        self.assertEqual(cfg["rate_limit"]["jitter_ratio"], 0.5)
        self.assertEqual(cfg["rate_limit"]["max_backoff_sec"], 60.0)
        self.assertGreaterEqual(len(warnings), 4)

        with self.assertRaises(ValueError):
            load_json_strict('{"rate_limit": {"poll_interval_sec": NaN}}')
        with self.assertRaises(ValueError):
            load_json_strict('{"rate_limit": {"poll_interval_sec": Infinity}}')

    def test_strict_type_parsing_rejects_bad_bools_and_booleans_as_numbers(self) -> None:
        with self.assertRaises(ValueError):
            normalize_config({"bootstrap": {"auto_discover_blocks": "maybe"}})
        with self.assertRaises(ValueError):
            normalize_config({"target_count": True})
        with self.assertRaises(ValueError):
            normalize_config({"ssh": {"sshd_port": True}})

        cfg = normalize_config({"bootstrap": {"auto_discover_blocks": "false"}})
        self.assertFalse(cfg["bootstrap"]["auto_discover_blocks"])

    def test_placeholder_detection_legacy_compat_and_auto_password_auth(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        example = load_json_strict((repo_root / "config.example.json").read_text(encoding="utf-8"))
        self.assertIsNone(example["ssh"]["allow_password_auth"])
        self.assertTrue(example["notifications"]["include_password"])

        cfg = normalize_config(example)
        errors, _ = validate_config(cfg)
        self.assertTrue(any("image_id" in e for e in errors))
        self.assertTrue(any("products[0]" in e for e in errors))
        self.assertTrue(any("blocks[0]" in e for e in errors))

        # credentials.example.env must keep EOS_CLIENT_ID / EOS_CLIENT_SECRET commented out
        env_example_lines = (repo_root / "credentials.example.env").read_text(encoding="utf-8").splitlines()
        self.assertFalse(any(l.strip().startswith("EOS_CLIENT_ID=") for l in env_example_lines))
        self.assertFalse(any(l.strip().startswith("EOS_CLIENT_SECRET=") for l in env_example_lines))

        # Legacy flat config with password only -> auto allow_password_auth resolves to True
        legacy = normalize_config(
            {
                "target_count": 1,
                "vm_name_prefix": "eos-m8",
                "disk_size_mb": 100000,
                "image_id": "11111111-1111-1111-1111-111111111111",
                "image_name": "Debian 13",
                "products": [{"name": "S8-16", "id": "33333333-3333-3333-3333-333333333333"}],
                "blocks": [
                    {
                        "name": "at-vie1-db",
                        "block_id": "44444444-4444-4444-4444-444444444444",
                        "network_id": "55555555-5555-5555-5555-555555555555",
                    }
                ],
                "root_password": "StrongLegacyPassword123!",
                "poll_interval_sec": 3.0,
                "attach_ipv4": True,
                "attach_ipv6": False,
                "telegram_bot_token": VALID_TEST_TG_TOKEN,
                "telegram_chat_id": "987654321",
            }
        )
        self.assertIsNone(legacy["ssh"]["allow_password_auth"])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EOS_SNIPER_SSH_PUBLIC_KEYS", None)
            os.environ.pop("EOS_SNIPER_SSH_PUBLIC_KEY_FILE", None)
            resolved_pw_only = apply_env_overrides(legacy)
        self.assertTrue(resolved_pw_only["ssh"]["allow_password_auth"])
        errors, _ = validate_config(resolved_pw_only)
        self.assertEqual(errors, [])
        self.assertEqual(resolved_pw_only["ssh"]["root_password"], "StrongLegacyPassword123!")
        self.assertFalse(resolved_pw_only["network"]["attach_ipv6"])
        self.assertTrue(resolved_pw_only["notifications"]["include_password"])

        # Same auto config with env-supplied SSH key -> auto allow_password_auth resolves to False
        with mock.patch.dict(os.environ, {"EOS_SNIPER_SSH_PUBLIC_KEYS": VALID_TEST_ED25519_KEY}):
            resolved_with_key = apply_env_overrides(legacy)
        self.assertFalse(resolved_with_key["ssh"]["allow_password_auth"])

    def test_ssh_lockout_and_key_validation(self) -> None:
        cfg = make_valid_config()
        cfg["ssh"]["authorized_keys"] = []
        cfg["ssh"]["root_password"] = "StrongPassword123!"
        cfg["ssh"]["allow_password_auth"] = False
        errors, _ = validate_config(cfg)
        self.assertTrue(any("lock out" in e for e in errors))

        cfg["ssh"]["allow_password_auth"] = True
        cfg["ssh"]["root_password"] = "Bad\nPassword"
        errors, _ = validate_config(cfg)
        self.assertTrue(any("newline" in e for e in errors))

        # SSH public key strict validation
        self.assertTrue(validate_ssh_public_key(VALID_TEST_ED25519_KEY))
        self.assertFalse(validate_ssh_public_key("ssh-dss AAAAB3NzaC1kc3MAAACBAP12345678901234567890== old@host"))
        self.assertFalse(validate_ssh_public_key("ssh-ed25519 NOT_VALID_BASE64!!! user@host"))
        self.assertFalse(validate_ssh_public_key(VALID_TEST_ED25519_KEY + "\x7f"))

    def test_webhook_telegram_and_env_placeholder_validation(self) -> None:
        err, _ = validate_webhook_url("file:///etc/passwd")
        self.assertIsNotNone(err)
        err, warn = validate_webhook_url("http://127.0.0.1:8080/hook")
        self.assertIsNone(err)
        self.assertIsNotNone(warn)

        cfg = make_valid_config()
        cfg["notifications"]["telegram_bot_token"] = "123456:SHORT"
        cfg["notifications"]["telegram_chat_id"] = "987654321"
        errors, _ = validate_config(cfg)
        self.assertTrue(any("telegram_bot_token" in e for e in errors))

        cfg["notifications"]["telegram_bot_token"] = VALID_TEST_TG_TOKEN
        cfg["notifications"]["telegram_chat_id"] = "-1001234567890"
        cfg["ssh"]["root_password"] = "StrongPassword123!"
        errors, warnings = validate_config(cfg)
        self.assertEqual(errors, [])
        self.assertTrue(any("group/channel" in w for w in warnings))

        with mock.patch.dict(os.environ, {"EOS_CLIENT_ID": "your-eos-client-id"}):
            errors, _ = validate_config(cfg)
            self.assertTrue(any("EOS_CLIENT_ID" in e for e in errors))

    def test_load_env_file_allowlist_quoting_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / "credentials.env"
            env_path.write_text(
                'EOS_CLIENT_ID="my-client" # trailing comment\n'
                "EOS_SNIPER_ROOT_PASSWORD=My#Hash#Pass123! # real comment\n"
                "LD_PRELOAD=/tmp/evil.so\n"
                "UNRELATED_VAR=123\n",
                encoding="utf-8",
            )
            os.chmod(env_path, 0o600)

            with mock.patch.dict(os.environ, {}, clear=False):
                for k in ("EOS_CLIENT_ID", "EOS_SNIPER_ROOT_PASSWORD", "LD_PRELOAD", "UNRELATED_VAR"):
                    os.environ.pop(k, None)
                loaded = load_env_file(env_path, override=True)
                self.assertEqual(loaded.get("EOS_CLIENT_ID"), "my-client")
                self.assertEqual(loaded.get("EOS_SNIPER_ROOT_PASSWORD"), "My#Hash#Pass123!")
                self.assertNotIn("LD_PRELOAD", loaded)
                self.assertNotIn("UNRELATED_VAR", loaded)

            # Group-writable env file must be refused
            os.chmod(env_path, 0o660)
            self.assertEqual(load_env_file(env_path, override=True), {})

            # Symlink env file must be refused
            os.chmod(env_path, 0o600)
            sym = Path(td) / "link.env"
            sym.symlink_to(env_path)
            self.assertEqual(load_env_file(sym, override=True), {})

            # filter_child_env strips EOS_SNIPER_* secrets while keeping EOS_CLIENT_*
            filtered = filter_child_env(
                {
                    "EOS_CLIENT_ID": "cid",
                    "EOS_CLIENT_SECRET": "csec",
                    "EOS_SNIPER_ROOT_PASSWORD": "pw",
                    "EOS_SNIPER_TELEGRAM_BOT_TOKEN": "tok",
                    "PATH": "/usr/bin",
                }
            )
            self.assertEqual(filtered["EOS_CLIENT_ID"], "cid")
            self.assertEqual(filtered["EOS_CLIENT_SECRET"], "csec")
            self.assertNotIn("EOS_SNIPER_ROOT_PASSWORD", filtered)
            self.assertNotIn("EOS_SNIPER_TELEGRAM_BOT_TOKEN", filtered)

    def test_secret_redaction_and_notifier_behavior(self) -> None:
        cfg = make_valid_config()
        cfg["ssh"]["root_password"] = "P@ss!99"
        cfg["notifications"]["telegram_bot_token"] = VALID_TEST_TG_TOKEN
        cfg["notifications"]["telegram_chat_id"] = "987654321"
        cfg["notifications"]["webhook_url"] = "https://hooks.example.com/api/v1/SuperSecretWebhookToken9999?token=QuerySecret123"

        pw_b64 = base64.b64encode(b"root:P@ss!99\n").decode("ascii")
        secrets = collect_secrets(cfg, include_root_password=True)
        raw = (
            f"URLError https://api.telegram.org/bot{VALID_TEST_TG_TOKEN}/sendMessage "
            f"Authorization: Bearer AbCdEfGh1234567890 "
            f"pw=P@ss!99 b64={pw_b64} wh={cfg['notifications']['webhook_url']}"
        )
        masked = redact_text(raw, secrets)
        self.assertNotIn("FAKE_TOKEN_0123456789abcdef", masked)
        self.assertNotIn("AbCdEfGh1234567890", masked)
        self.assertNotIn("P@ss!99", masked)
        self.assertNotIn(pw_b64, masked)
        self.assertNotIn("SuperSecretWebhookToken9999", masked)
        self.assertNotIn("QuerySecret123", masked)

        # Notifier preserves intentional root_password in outbound message, scrubs EOS_CLIENT_SECRET,
        # and blocks HTTP redirects on POST.
        sent_payloads: list[dict[str, Any]] = []

        class _DummyResp:
            status = 200

            def __enter__(self) -> _DummyResp:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

        with mock.patch.dict(os.environ, {"EOS_CLIENT_SECRET": "SuperClientSecretXYZ"}):
            notifier = Notifier(cfg, dry_run=False)
            with mock.patch.object(
                notifier._opener,
                "open",
                side_effect=lambda req, timeout=10: (sent_payloads.append(json.loads(req.data.decode("utf-8"))), _DummyResp())[1],
            ):
                notifier.send("密码: P@ss!99 | leaked=SuperClientSecretXYZ")

        self.assertEqual(len(sent_payloads), 2)
        self.assertIn("P@ss!99", sent_payloads[0]["text"])
        self.assertNotIn("SuperClientSecretXYZ", sent_payloads[0]["text"])

        # Verify redirect handler raises HTTPError on redirect
        redirect_handlers = [
            h for h in notifier._opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
        ]
        self.assertEqual(len(redirect_handlers), 1)
        dummy_req = mock.MagicMock(full_url="https://hooks.example.com/hook")
        with self.assertRaises(urllib.error.HTTPError):
            redirect_handlers[0].redirect_request(dummy_req, None, 302, "Found", {}, "http://169.254.169.254/")

        # Verify Notifier rejects non-http(s) webhook scheme without opening
        bad_cfg = make_valid_config()
        bad_cfg["notifications"]["webhook_url"] = "file:///etc/passwd"
        bad_notifier = Notifier(bad_cfg, dry_run=False)
        with mock.patch.object(bad_notifier._opener, "open") as mock_open:
            bad_notifier.send("hello")
            mock_open.assert_not_called()

    def test_append_block_patches_empty_network_and_does_not_leak_env_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            base_cfg = make_valid_config()
            base_cfg["blocks"][0]["network_id"] = ""
            base_cfg["blocks"][0]["acl_id"] = ""
            paths.config_path.write_text(json.dumps(base_cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o600)

            with mock.patch.dict(os.environ, {"EOS_SNIPER_ROOT_PASSWORD": "EnvOnlySuperSecret!"}):
                loaded, _ = load_config(paths)
                self.assertEqual(loaded["ssh"]["root_password"], "EnvOnlySuperSecret!")

                # 1. Patch existing block with empty network_id in place
                append_block_to_config_file(
                    paths.config_path,
                    {
                        "name": "at-vie1-db",
                        "block_id": "44444444-4444-4444-4444-444444444444",
                        "network_id": "net-patched-1",
                        "acl_id": "acl-patched-1",
                    },
                )
                # 2. Append brand-new block
                append_block_to_config_file(
                    paths.config_path,
                    {
                        "name": "at-vie1-dc",
                        "block_id": "77777777-7777-7777-7777-777777777777",
                        "network_id": "88888888-8888-8888-8888-888888888888",
                        "acl_id": "",
                    },
                )
                on_disk_text = paths.config_path.read_text(encoding="utf-8")
                on_disk = json.loads(on_disk_text)
                self.assertNotIn("EnvOnlySuperSecret!", on_disk_text)
                self.assertEqual(on_disk["blocks"][0]["network_id"], "net-patched-1")
                self.assertEqual(on_disk["blocks"][0]["acl_id"], "acl-patched-1")
                self.assertEqual(len(on_disk["blocks"]), 2)
                self.assertEqual(stat.S_IMODE(paths.config_path.stat().st_mode), 0o600)


class TestErrorClassificationAndEosctl(unittest.TestCase):
    def test_classify_real_eos_errors(self) -> None:
        mem_err = (
            "errors | - context: | remainingMemoryGib: 0 | "
            "kind: compute.vms.errors.orgMemoryLimitReached | "
            "message: Not enough memory left in this organization. | status_code | 422"
        )
        kind, code, _, rem = classify_error(1, None, mem_err)
        self.assertEqual(kind, "org_memory_limit")
        self.assertEqual(code, 422)
        self.assertEqual(rem, 0.0)

        prod_err = (
            "errors | - kind: compute.vms.errors.productUnavailable | "
            "message: This product is no longer available. | status_code | 422"
        )
        kind, code, _, _ = classify_error(1, None, prod_err)
        self.assertEqual(kind, "product_unavailable")
        self.assertEqual(code, 422)

        rate_err = "status_code: 429 Too Many Requests; Retry-After: 12"
        kind, code, retry_after, _ = classify_error(1, None, rate_err)
        self.assertEqual(kind, "rate_limit")
        self.assertEqual(code, 429)
        self.assertEqual(retry_after, 12.0)

        unavail_err = "compute.vms.errors.createNotAvailable | status_code | 409"
        kind, code, _, _ = classify_error(1, None, unavail_err)
        self.assertEqual(kind, "block_unavailable")
        self.assertEqual(code, 409)

    def test_classify_error_429_uuid_no_false_positive_and_structured_json(self) -> None:
        # UUID containing '429' in a 422 orgMemoryLimitReached must NOT be misclassified as rate_limit
        structured = {
            "status_code": 422,
            "request_id": "req-4290-abcd-4291",
            "errors": [
                {
                    "kind": "compute.vms.errors.orgMemoryLimitReached",
                    "context": {"remainingMemoryGib": "16"},
                }
            ],
        }
        kind, code, _, rem = classify_error(1, structured, "block 12344295-aaaa failed")
        self.assertEqual(kind, "org_memory_limit")
        self.assertEqual(code, 422)
        self.assertEqual(rem, 16.0)

        # 409 name conflict must classify as 'conflict', not 'block_unavailable'
        kind, code, _, _ = classify_error(1, {"status_code": 409}, "VM name already exists (conflict)")
        self.assertEqual(kind, "conflict")
        self.assertEqual(code, 409)

        # JSON-quoted keys in raw stderr text must parse status_code & retry_after
        kind, code, retry_after, _ = classify_error(1, None, '{"status_code": 429, "retry_after": "7.5"}')
        self.assertEqual(kind, "rate_limit")
        self.assertEqual(code, 429)
        self.assertEqual(retry_after, 7.5)

    def test_eosctl_env_stripping_timeout_redaction_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            client = EosctlClient(eosctl_config_dir=Path(td) / "eosctl-config", binary="eosctl", dry_run=False)
            with mock.patch.dict(
                os.environ,
                {
                    "EOS_CLIENT_ID": "cid-1",
                    "EOS_CLIENT_SECRET": "csec-1",
                    "EOS_SNIPER_ROOT_PASSWORD": "SecretPassShouldNotLeak",
                    "EOS_SNIPER_TELEGRAM_BOT_TOKEN": VALID_TEST_TG_TOKEN,
                },
            ):
                child_env = client._build_env()
                self.assertEqual(child_env["EOS_CLIENT_ID"], "cid-1")
                self.assertEqual(child_env["EOS_NO_TELEMETRY"], "1")
                self.assertNotIn("EOS_SNIPER_ROOT_PASSWORD", child_env)
                self.assertNotIn("EOS_SNIPER_TELEGRAM_BOT_TOKEN", child_env)

            # Timeout stderr must not leak full vm_exec script argv
            with mock.patch(
                "eos_sniper.eosctl.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["eosctl"], timeout=10),
            ):
                res = client.vm_exec("vm-123", "echo SUPER_SECRET_BASE64_PAYLOAD", timeout=10)
            self.assertEqual(res.error_kind, "timeout")
            self.assertNotIn("SUPER_SECRET_BASE64_PAYLOAD", res.stderr)

            # Dry-run create_network returns acl_ids so ACL policy dry-run executes
            dry_client = EosctlClient(eosctl_config_dir=Path(td) / "eosctl-config", dry_run=True)
            net_res = dry_client.create_network("blk-1", "net-1")
            self.assertTrue(net_res.ok and net_res.dry_run)
            self.assertTrue(net_res.data["acl_ids"])


class TestProvisionerAndStateStore(unittest.TestCase):
    def test_state_store_backs_up_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "provisioned.json"
            p.write_text("{corrupt json", encoding="utf-8")
            store = StateStore(p)
            data = store.load()
            self.assertEqual(data, {"vms": {}})
            backups = list(Path(td).glob("provisioned.json.corrupt.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

    def test_provision_vm_full_flow_and_tg_password_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = make_valid_config()
            cfg["ssh"]["root_password"] = "VisiblePass123!"
            cfg["ssh"]["allow_password_auth"] = True
            cfg["notifications"]["include_password"] = True

            client = FakeEosctlClient(Path(td), dry_run=False)
            client.get_ip_results = [
                EosctlResult(0, {"id": "ip-v4-1", "ip": "203.0.113.42", "status": "ready"}, "", ""),
                EosctlResult(0, {"id": "ip-v6-1", "ip": "2001:db8::42", "status": "ready"}, "", ""),
            ]
            notifier = FakeNotifier(cfg, dry_run=False)
            store = StateStore(Path(td) / "provisioned.json")
            stop_ev = threading.Event()

            provision_vm(
                client=client,
                notifier=notifier,
                store=store,
                cfg=cfg,
                vm_info={"id": "vm-100", "name": "eos-test-1"},
                block_cfg=cfg["blocks"][0],
                product_name="S8-16",
                stop_event=stop_ev,
            )
            saved = store.load()["vms"]["vm-100"]
            self.assertEqual(saved["stage"], "ready")
            self.assertTrue(saved["ssh_ready"])
            self.assertEqual(saved["public_ipv4"], "203.0.113.42")
            self.assertEqual(saved["public_ipv6"], "2001:db8::42")
            self.assertNotIn("root_password", saved)
            self.assertEqual(len(notifier.messages), 1)
            self.assertIn("密码: VisiblePass123!", notifier.messages[0])
            # Verify POSIX sh -c invocation (Alpine-safe)
            exec_calls = [c for c in client.mutating_calls if c[:3] == ["compute", "vm", "exec"]]
            self.assertEqual(len(exec_calls), 1)
            self.assertTrue(exec_calls[0][-1].startswith("sh -c "))

    def test_provision_vm_terminal_state_skips_ip_allocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.get_vm_results = [
                EosctlResult(0, {"id": "vm-bad", "status": "error", "power_state": "stopped"}, "", "")
            ]
            notifier = FakeNotifier(cfg, dry_run=False)
            store = StateStore(Path(td) / "provisioned.json")

            provision_vm(
                client=client,
                notifier=notifier,
                store=store,
                cfg=cfg,
                vm_info={"id": "vm-bad", "name": "eos-test-bad"},
                block_cfg=cfg["blocks"][0],
                product_name="S8-16",
                stop_event=threading.Event(),
            )
            self.assertEqual(store.load()["vms"]["vm-bad"]["stage"], "vm_error")
            self.assertEqual(client.mutating_calls, [])
            self.assertTrue(any("异常状态" in m for m in notifier.messages))

    def test_attach_dedicated_ip_failure_returns_none_and_records_pending(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.get_ip_results = [
                EosctlResult(0, {"id": "ip-v4-1", "ip": "203.0.113.55", "status": "ready", "vm_id": None}, "", ""),
                EosctlResult(0, {"id": "ip-v4-1", "ip": "203.0.113.55", "status": "ready", "vm_id": None}, "", ""),
            ]
            client.attach_ip_results = [
                EosctlResult(1, None, "", "attach failed", error_kind="unknown") for _ in range(5)
            ]
            pending: list[str] = []
            with mock.patch("eos_sniper.provisioner._sleep_or_abort", return_value=False):
                ip = attach_dedicated_ip(
                    client=client,
                    vm_id="vm-1",
                    vm_name="eos-1",
                    network_id="net-1",
                    family=4,
                    stop_event=threading.Event(),
                    pending_ip_ids=pending,
                )
            self.assertIsNone(ip)
            self.assertEqual(pending, ["ip-v4-1"])

    def test_two_stage_shutdown_finishes_on_first_signal_aborts_on_force(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = make_valid_config()
            cfg["ssh"]["configure_ssh"] = False
            cfg["network"]["attach_ipv6"] = False

            # Stage 1: stop_event set (1st SIGTERM) -> still finishes provisioning cleanly
            client1 = FakeEosctlClient(Path(td), dry_run=False)
            client1.get_ip_results = [
                EosctlResult(0, {"id": "ip-v4-1", "ip": "203.0.113.99", "status": "ready"}, "", "")
            ]
            store1 = StateStore(Path(td) / "p1.json")
            stop_ev = threading.Event()
            stop_ev.set()
            force_ev = threading.Event()
            provision_vm(
                client=client1,
                notifier=FakeNotifier(cfg),
                store=store1,
                cfg=cfg,
                vm_info={"id": "vm-grace", "name": "eos-grace"},
                block_cfg=cfg["blocks"][0],
                product_name="S8-16",
                stop_event=stop_ev,
                force_stop_event=force_ev,
            )
            self.assertEqual(store1.load()["vms"]["vm-grace"]["stage"], "ready")
            self.assertEqual(store1.load()["vms"]["vm-grace"]["public_ipv4"], "203.0.113.99")

            # Stage 2: force_stop_event set (2nd SIGTERM) -> aborts cleanly before IP creation
            client2 = FakeEosctlClient(Path(td), dry_run=False)
            store2 = StateStore(Path(td) / "p2.json")
            force_ev.set()
            provision_vm(
                client=client2,
                notifier=FakeNotifier(cfg),
                store=store2,
                cfg=cfg,
                vm_info={"id": "vm-force", "name": "eos-force"},
                block_cfg=cfg["blocks"][0],
                product_name="S8-16",
                stop_event=stop_ev,
                force_stop_event=force_ev,
            )
            self.assertEqual(store2.load()["vms"]["vm-force"]["stage"], "interrupted")
            self.assertEqual(client2.mutating_calls, [])


class TestEngineControls(unittest.TestCase):
    def test_dry_run_performs_zero_mutating_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=True)
            client.blocks_queue = [
                EosctlResult(
                    0,
                    [
                        {
                            "id": "44444444-4444-4444-4444-444444444444",
                            "name": "at-vie1-db",
                            "architecture": "amd64",
                            "_actions": ["vms:_create"],
                        }
                    ],
                    "",
                    "",
                )
            ]
            notifier = FakeNotifier(cfg, dry_run=True)
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=notifier,
                store=StateStore(paths.provisioned_path),
                dry_run=True,
                once=True,
            )
            rc = engine.run()
            self.assertEqual(rc, 0)
            self.assertEqual(client.mutating_calls, [])
            self.assertEqual(notifier.messages, [])
            self.assertFalse(paths.provisioned_path.exists())

    def test_preconfigured_block_missing_network_bootstraps_and_patches_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            cfg["target_count"] = 1
            cfg["max_new_vms_per_run"] = 1
            cfg["ssh"]["configure_ssh"] = False
            cfg["network"]["attach_ipv4"] = False
            cfg["network"]["attach_ipv6"] = False
            cfg["bootstrap"]["auto_bootstrap_network"] = True
            cfg["bootstrap"]["acl_policy"] = "ssh_only"
            cfg["blocks"][0]["network_id"] = ""
            cfg["blocks"][0]["acl_id"] = ""
            paths.config_path.write_text(json.dumps(cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o600)

            client = FakeEosctlClient(Path(td), dry_run=False)
            client.blocks_queue = [
                EosctlResult(
                    0,
                    [
                        {
                            "id": "44444444-4444-4444-4444-444444444444",
                            "name": "at-vie1-db",
                            "architecture": "amd64",
                            "_actions": ["vms:_create"],
                        }
                    ],
                    "",
                    "",
                )
            ]
            client.create_vm_results = [
                EosctlResult(0, {"id": "vm-bootstrapped-1", "name": "eos-test-1"}, "", "")
            ]
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
                dry_run=False,
                once=True,
            )
            rc = engine.run()
            self.assertEqual(rc, 0)

            net_creates = [c for c in client.mutating_calls if c[:3] == ["compute", "network", "create"]]
            acl_creates = [c for c in client.mutating_calls if c[:5] == ["compute", "network", "acl", "rule", "create"]]
            vm_creates = [c for c in client.mutating_calls if c[:3] == ["compute", "vm", "create"]]
            self.assertEqual(len(net_creates), 1)
            self.assertEqual(len(acl_creates), 1)
            self.assertEqual(len(vm_creates), 1)
            self.assertIn("net-auto-1", vm_creates[0])

            # Disk config was patched in place with net-auto-1
            on_disk = json.loads(paths.config_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["blocks"][0]["network_id"], "net-auto-1")

    def test_acl_policy_deduplication_case_direction_and_port_range(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.acl_rules_data = [
                {
                    "acl_id": "acl-1",
                    "action": "ALLOW",
                    "protocol": "TCP",
                    "direction": "inbound",
                    "sources": ["0.0.0.0/0"],
                    "destination_ports": ["20-25"],
                }
            ]
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
            )
            engine._ensure_acl_policy("acl-1", "at-vie1-db", "ssh_only")
            self.assertEqual(client.mutating_calls, [])

            # Outbound-only rule should NOT satisfy inbound ssh_only
            client.acl_rules_data = [
                {
                    "acl_id": "acl-2",
                    "action": "ALLOW",
                    "protocol": "TCP",
                    "direction": "outbound",
                    "destination_ports": ["22"],
                }
            ]
            engine._ensure_acl_policy("acl-2", "at-vie1-db", "ssh_only")
            self.assertEqual(len(client.mutating_calls), 1)

    def test_product_unavailable_fallback_and_quota_auto_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.products_data = [
                {"id": "22222222-2222-2222-2222-222222222222", "name": "M8-32", "active": True, "ram_size": 32768, "block_ids": []},
                {"id": "33333333-3333-3333-3333-333333333333", "name": "S8-16", "active": True, "ram_size": 16384, "block_ids": []},
            ]
            client.create_vm_results = [
                EosctlResult(1, None, "", "productUnavailable", error_kind="product_unavailable", status_code=422),
                EosctlResult(
                    1,
                    None,
                    "",
                    "orgMemoryLimitReached remainingMemoryGib: 0",
                    error_kind="org_memory_limit",
                    status_code=422,
                    remaining_memory_gib=0.0,
                ),
            ]
            client.blocks_queue = [
                EosctlResult(
                    0,
                    [
                        {
                            "id": "44444444-4444-4444-4444-444444444444",
                            "name": "at-vie1-db",
                            "architecture": "amd64",
                            "_actions": ["vms:_create"],
                        }
                    ],
                    "",
                    "",
                )
            ]
            notifier = FakeNotifier(cfg, dry_run=False)
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=notifier,
                store=StateStore(paths.provisioned_path),
                dry_run=False,
                once=False,
            )
            rc = engine.run()
            self.assertEqual(rc, 0)
            self.assertEqual(len(client.mutating_calls), 2)
            self.assertTrue(
                engine._is_product_on_cooldown(
                    "44444444-4444-4444-4444-444444444444", "22222222-2222-2222-2222-222222222222"
                )
            )
            self.assertTrue(any("配额已满" in m for m in notifier.messages))

            # Direct probe with allow_fallback=False and 16 GiB remaining must NOT report global quota_exhausted
            client2 = FakeEosctlClient(Path(td), dry_run=False)
            client2.products_data = list(client.products_data)
            client2.create_vm_results = [
                EosctlResult(
                    1,
                    None,
                    "",
                    "orgMemoryLimitReached remainingMemoryGib: 16",
                    error_kind="org_memory_limit",
                    status_code=422,
                    remaining_memory_gib=16.0,
                )
            ]
            engine2 = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client2,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
            )
            engine2._refresh_product_catalog()
            _, _, reason, _ = engine2.try_create_vm(cfg["blocks"][0], "eos-probe-1", allow_fallback=False)
            self.assertNotEqual(reason, "quota_exhausted")

    def test_auth_error_circuit_breaker_returns_exit_4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            cfg["safety"]["auth_error_threshold"] = 2
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.blocks_queue = [
                EosctlResult(1, None, "", "unauthorized", error_kind="auth_error", status_code=401),
                EosctlResult(1, None, "", "unauthorized", error_kind="auth_error", status_code=401),
            ]
            notifier = FakeNotifier(cfg, dry_run=False)
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=notifier,
                store=StateStore(paths.provisioned_path),
            )
            with mock.patch.object(engine, "_sleep_jittered", return_value=None):
                rc = engine.run()
            self.assertEqual(rc, EXIT_AUTH_ERROR)
            self.assertEqual(rc, 4)
            self.assertEqual(len(notifier.messages), 1)

    def test_create_vm_timeout_reconciles_existing_vm_without_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.create_vm_results = [
                EosctlResult(-1, None, "", "command timed out", error_kind="timeout")
            ]
            client.vms_data = [
                {
                    "id": "vm-server-side-1",
                    "name": "eos-test-1",
                    "block_id": "44444444-4444-4444-4444-444444444444",
                }
            ]
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
            )
            vm_obj, prod_name, fail_reason, _ = engine.try_create_vm(cfg["blocks"][0], "eos-test-1", allow_fallback=True)
            self.assertIsNone(fail_reason)
            self.assertEqual(vm_obj["id"], "vm-server-side-1")
            self.assertEqual(prod_name, "M8-32")
            # Must NOT fall back and issue a second create_vm
            self.assertEqual(len(client.mutating_calls), 1)

    def test_multi_block_failure_does_not_starve_healthy_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            cfg["target_count"] = 1
            cfg["max_new_vms_per_run"] = 1
            cfg["ssh"]["configure_ssh"] = False
            cfg["network"]["attach_ipv4"] = False
            cfg["network"]["attach_ipv6"] = False
            cfg["blocks"].append(
                {
                    "name": "at-vie1-dc",
                    "block_id": "77777777-7777-7777-7777-777777777777",
                    "network_id": "88888888-8888-8888-8888-888888888888",
                    "acl_id": "",
                }
            )
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.blocks_queue = [
                EosctlResult(
                    0,
                    [
                        {
                            "id": "44444444-4444-4444-4444-444444444444",
                            "name": "at-vie1-db",
                            "architecture": "amd64",
                            "_actions": ["vms:_create"],
                        },
                        {
                            "id": "77777777-7777-7777-7777-777777777777",
                            "name": "at-vie1-dc",
                            "architecture": "amd64",
                            "_actions": ["vms:_create"],
                        },
                    ],
                    "",
                    "",
                )
            ]
            client.create_vm_results = [
                EosctlResult(1, None, "", "createNotAvailable", error_kind="block_unavailable", status_code=409),
                EosctlResult(0, {"id": "vm-on-b2", "name": "eos-test-1"}, "", ""),
            ]
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
                once=True,
            )
            rc = engine.run()
            self.assertEqual(rc, 0)
            self.assertEqual(len(client.mutating_calls), 2)
            self.assertIn("77777777-7777-7777-7777-777777777777", client.mutating_calls[1])

    def test_rate_limit_sleep_honors_retry_after_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            cfg["rate_limit"]["jitter_ratio"] = 0.25
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=FakeEosctlClient(Path(td), dry_run=True),
                notifier=FakeNotifier(cfg, dry_run=True),
                store=StateStore(paths.provisioned_path),
            )
            observed: list[float] = []
            with mock.patch.object(engine.stop_event, "wait", side_effect=lambda d: observed.append(d)):
                for _ in range(10):
                    engine._sleep_jittered(base_sec=3.0, min_sec=12.0)
            self.assertTrue(all(d >= 12.0 for d in observed), msg=f"Slept below Retry-After: {observed}")

    def test_single_instance_lock_permission_none_and_pause_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            lock1 = SingleInstanceLock(paths.lock_path)
            lock2 = SingleInstanceLock(paths.lock_path)
            self.assertTrue(lock1.acquire())
            self.assertTrue(lock2.is_locked())
            self.assertFalse(lock2.acquire())

            # PermissionError on os.open returns None (not False/'idle')
            with mock.patch("eos_sniper.engine.os.open", side_effect=PermissionError("denied")):
                self.assertIsNone(lock2.is_locked())

            lock1.release()
            self.assertTrue(lock2.acquire())
            lock2.release()

            # Pause file skips block polling cleanly under --once
            paths.pause_path.write_text('{"reason":"maintenance"}\n', encoding="utf-8")
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=True)
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg, dry_run=True),
                store=StateStore(paths.provisioned_path),
                dry_run=True,
                once=True,
            )
            rc = engine.run()
            self.assertEqual(rc, 0)
            block_polls = [c for c in client.readonly_calls if c[:3] == ["compute", "block", "list"]]
            self.assertEqual(block_polls, [])


class TestCliWizardAndOps(unittest.TestCase):
    def test_cli_smoke_and_global_args_before_or_after_subcommand(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        sniper = repo_root / "sniper.py"
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                [sys.executable, str(sniper), "init", "--from-example", "--force", "--workdir", td],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )
            self.assertIn("Created", res.stdout)
            self.assertTrue((Path(td) / "config.json").exists())
            self.assertEqual(stat.S_IMODE((Path(td) / "config.json").stat().st_mode), 0o600)

            # Pause & resume with --workdir AFTER subcommand
            subprocess.run([sys.executable, str(sniper), "pause", "--workdir", td, "--reason", "test"], check=True)
            self.assertTrue((Path(td) / ".sniper.paused").exists())
            self.assertEqual(stat.S_IMODE((Path(td) / ".sniper.paused").stat().st_mode), 0o600)
            subprocess.run([sys.executable, str(sniper), "resume", "--workdir", td], check=True)
            self.assertFalse((Path(td) / ".sniper.paused").exists())

            # Render systemd unit dry-run
            svc = subprocess.run(
                [sys.executable, str(sniper), "--workdir", td, "install-service", "--dry-run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )
            self.assertIn(f"WorkingDirectory={Path(td).resolve()}", svc.stdout)
            self.assertIn("UMask=0077", svc.stdout)
            self.assertIn("RestartPreventExitStatus=4", svc.stdout)
            self.assertIn("TimeoutStopSec=180", svc.stdout)
            self.assertNotIn("ProtectSystem=strict", svc.stdout)

    def test_secure_file_handler_and_redacting_formatter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "sniper.log"
            secret = "FormatterSecretPass99!"
            logger = setup_logging(log_path, level="INFO", secrets=[secret])
            try:
                try:
                    raise RuntimeError(f"boom {secret} https://api.telegram.org/bot{VALID_TEST_TG_TOKEN}/sendMessage")
                except RuntimeError:
                    logger.exception("Failure payload=%s", {"pw": secret})
                for h in logger.handlers:
                    h.flush()
                self.assertIsInstance(logger.handlers[0].formatter, SecretRedactingFormatter)
            finally:
                for h in list(logger.handlers):
                    h.close()
                logger.handlers.clear()
            self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)
            content = log_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, content)
            self.assertNotIn("FAKE_TOKEN_0123456789abcdef", content)
            self.assertIn("***REDACTED***", content)

    def test_install_service_quoting_user_home_and_service_name_validation(self) -> None:
        self.assertEqual(_normalize_service_name("eos-sniper.service"), "eos-sniper")
        for bad in ("../evil", "a/b", "foo..bar", "", ".service"):
            with self.assertRaises(ValueError):
                _normalize_service_name(bad)

        with tempfile.TemporaryDirectory(prefix="eos sniper %20 ") as td:
            paths = resolve_paths(workdir=td)
            unit = _render_service_unit(paths=paths, user="daemon", service_name="eos-sniper.service")
            self.assertIn("User=daemon", unit)
            self.assertNotIn('Environment="HOME=/root"', unit)
            self.assertIn("%%20", unit)
            self.assertIn('Environment="EOS_SNIPER_HOME=', unit)
            self.assertIn('ExecStart="', unit)

    def test_status_permission_denied_lock_logs_and_max_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            paths.log_path.write_text("line1\nline2\nline3\n", encoding="utf-8")

            # status shows UNKNOWN (permission denied) when is_locked returns None
            buf = io.StringIO()
            with mock.patch("eos_sniper.cli.SingleInstanceLock.is_locked", return_value=None), mock.patch(
                "sys.stdout", buf
            ):
                rc = cli_main(["status", "--workdir", td, "--offline"])
            self.assertEqual(rc, 0)
            self.assertIn("UNKNOWN (permission denied)", buf.getvalue())

            # logs --file --lines 0 outputs nothing; negative returns 1; unit-absent falls back to file
            buf0 = io.StringIO()
            with mock.patch("sys.stdout", buf0):
                self.assertEqual(cli_main(["logs", "--workdir", td, "--file", "--lines", "0"]), 0)
            self.assertEqual(buf0.getvalue(), "")
            self.assertEqual(cli_main(["logs", "--workdir", td, "--file", "--lines", "-1"]), 1)

            buf_fb = io.StringIO()
            with mock.patch("sys.stdout", buf_fb):
                self.assertEqual(
                    cli_main(["logs", "--workdir", td, "--service-name", "nonexistent-eos-svc", "-n", "2"]), 0
                )
            self.assertEqual(buf_fb.getvalue().splitlines(), ["line2", "line3"])

            # --max-runtime rejects negative / non-finite
            for bad in ("-1", "nan", "inf"):
                self.assertEqual(cli_main(["run", "--workdir", td, "--max-runtime", bad]), 1)

    def test_wizard_empty_resources_retry_arm64_and_lockout_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            # Empty products aborts cleanly without IndexError
            c_empty = FakeEosctlClient(Path(td))
            c_empty.blocks_queue = [EosctlResult(0, [{"id": "b1", "name": "blk1", "architecture": "amd64"}], "", "")]
            c_empty.products_data = []
            self.assertEqual(run_init_wizard(paths, c_empty, force=True), 1)

            # discover handles JSON null without TypeError
            c_null = FakeEosctlClient(Path(td))
            c_null.blocks_queue = [
                EosctlResult(0, [{"id": "b1", "name": None, "architecture": None, "_actions": []}], "", "")
            ]
            self.assertEqual(run_discover(c_null, as_json=False), 0)

            # arm64 block + bad int/float retry + skip detected key + SSH lockout guard
            fake_home = Path(td)
            (fake_home / ".ssh").mkdir()
            (fake_home / ".ssh" / "id_ed25519.pub").write_text(VALID_TEST_ED25519_KEY + "\n", encoding="utf-8")

            c_arm = FakeEosctlClient(Path(td))
            c_arm.blocks_queue = [
                EosctlResult(0, [{"id": "b-arm", "name": "blk-arm", "architecture": "arm64", "_actions": []}], "", "")
            ]
            c_arm.networks_data = [{"id": "n-arm", "name": "net-arm", "block_id": "b-arm", "status": "ready", "acl_ids": []}]
            c_arm.products_data = [
                {"id": "p-arm", "name": "A8-16", "active": True, "ram_size": 16384, "cpu_count": 8, "architecture": "arm64"}
            ]
            c_arm.images_data = [{"id": "i-arm", "name": "Debian 13", "active": True, "architecture": "arm64"}]

            inputs = [
                "1", "1", "1",
                "100GB", "100000",  # retry bad int
                "1", "eos-arm",
                "n", "none",        # skip detected SSH key
                "n", "n",           # decline password -> lockout guard -> disable configure_ssh
                "3s", "3.0",        # retry bad float
                "n", "n", "ssh_only",
            ]
            with mock.patch("eos_sniper.wizard.Path.home", return_value=fake_home), mock.patch(
                "builtins.input", side_effect=inputs
            ), mock.patch("getpass.getpass", return_value=""):
                rc = run_init_wizard(paths, c_arm, force=True)
            self.assertEqual(rc, 0)
            saved = json.loads(paths.config_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["filters"]["allowed_architectures"], ["arm64"])
            self.assertEqual(saved["ssh"]["authorized_keys_file"], "")
            self.assertFalse(saved["ssh"]["configure_ssh"])
            self.assertTrue(saved["notifications"]["include_password"])

    def test_validate_online_api_failures_malformed_entries_and_fix_perms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            paths.config_path.write_text(json.dumps(cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o644)
            paths.log_path.write_text("log\n", encoding="utf-8")
            os.chmod(paths.log_path, 0o644)
            paths.eosctl_config_dir.mkdir(parents=True, exist_ok=True)
            token_file = paths.eosctl_config_dir / "token.json"
            token_file.write_text("{}\n", encoding="utf-8")
            os.chmod(paths.eosctl_config_dir, 0o755)
            os.chmod(token_file, 0o644)

            # 1. --fix-perms fixes config, log, eosctl-config dir & children
            c_ok = FakeEosctlClient(Path(td))
            c_ok.blocks_queue = [
                EosctlResult(
                    0, [{"id": "44444444-4444-4444-4444-444444444444", "name": "at-vie1-db", "architecture": "amd64"}], "", ""
                )
            ]
            c_ok.networks_data = [
                {
                    "id": "55555555-5555-5555-5555-555555555555",
                    "block_id": "44444444-4444-4444-4444-444444444444",
                    "status": "ready",
                    "acl_ids": ["66666666-6666-6666-6666-666666666666"],
                }
            ]
            c_ok.products_data = [
                {"id": "22222222-2222-2222-2222-222222222222", "name": "M8-32", "active": True},
                {"id": "33333333-3333-3333-3333-333333333333", "name": "S8-16", "active": True},
            ]
            c_ok.images_data = [{"id": "11111111-1111-1111-1111-111111111111", "name": "Debian 13", "active": True}]
            self.assertEqual(run_validate(paths, c_ok, online=True, fix_perms=True), 0)
            self.assertEqual(stat.S_IMODE(paths.config_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths.log_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths.eosctl_config_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)

            # 2. Failed online list_networks/products/images must fail validation (never false PASSED)
            c_fail = FakeEosctlClient(Path(td))
            c_fail.blocks_queue = [
                EosctlResult(
                    0, [{"id": "44444444-4444-4444-4444-444444444444", "name": "at-vie1-db", "architecture": "amd64"}], "", ""
                )
            ]
            c_fail.networks_ok = False
            c_fail.products_ok = False
            c_fail.images_ok = False
            self.assertEqual(run_validate(paths, c_fail, online=True), 1)

            # 3. Network belonging to different block fails online validation
            c_wrong_net = FakeEosctlClient(Path(td))
            c_wrong_net.blocks_queue = [
                EosctlResult(
                    0, [{"id": "44444444-4444-4444-4444-444444444444", "name": "at-vie1-db", "architecture": "amd64"}], "", ""
                )
            ]
            c_wrong_net.networks_data = [
                {"id": "55555555-5555-5555-5555-555555555555", "block_id": "OTHER-BLOCK", "status": "ready"}
            ]
            c_wrong_net.products_data = list(c_ok.products_data)
            c_wrong_net.images_data = list(c_ok.images_data)
            self.assertEqual(run_validate(paths, c_wrong_net, online=True), 1)

            # 4. Malformed config entries missing block_id/id do not crash with KeyError
            bad_cfg = {
                "target_count": 1,
                "image_id": "11111111-1111-1111-1111-111111111111",
                "products": [{"name": "S8-16"}],
                "blocks": [{"name": "b1"}],
                "ssh": {"configure_ssh": False},
            }
            paths.config_path.write_text(json.dumps(bad_cfg), encoding="utf-8")
            c_mal = FakeEosctlClient(Path(td))
            c_mal.blocks_queue = [EosctlResult(0, [], "", "")]
            self.assertEqual(run_validate(paths, c_mal, online=True), 1)

            # 5. Placeholder network_id with auto_bootstrap_network=True passes validate --online
            auto_cfg = make_valid_config()
            auto_cfg["bootstrap"]["auto_bootstrap_network"] = True
            auto_cfg["blocks"][0]["network_id"] = "YOUR_NETWORK_ID"
            auto_cfg["blocks"][0]["acl_id"] = ""
            paths.config_path.write_text(json.dumps(auto_cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o600)
            c_auto = FakeEosctlClient(Path(td))
            c_auto.blocks_queue = [
                EosctlResult(
                    0, [{"id": "44444444-4444-4444-4444-444444444444", "name": "at-vie1-db", "architecture": "amd64"}], "", ""
                )
            ]
            c_auto.networks_data = []
            c_auto.products_data = list(c_ok.products_data)
            c_auto.images_data = list(c_ok.images_data)
            self.assertEqual(run_validate(paths, c_auto, online=True), 0)

    def test_validate_fix_perms_loads_custom_eosctl_after_chmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            paths.config_path.write_text(json.dumps(cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o600)

            fake_bin = Path(td) / "custom-eosctl"
            fake_bin.write_text("#!/bin/sh\necho 9.9.9\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)

            paths.env_path.write_text(f"EOS_SNIPER_EOSCTL_BIN={fake_bin}\n", encoding="utf-8")
            os.chmod(paths.env_path, 0o664)

            buf = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("EOS_SNIPER_EOSCTL_BIN", None)
                with mock.patch("sys.stdout", buf):
                    rc = cli_main(["validate", "--workdir", td, "--fix-perms"])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(paths.env_path.stat().st_mode), 0o600)
            self.assertIn(f"OK   eosctl: {fake_bin} (9.9.9)", buf.getvalue())

    def test_try_create_vm_unknown_remaining_mem_early_stop_not_quota_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.products_data = [
                {"id": "22222222-2222-2222-2222-222222222222", "name": "M8-32", "active": True, "ram_size": 32768, "block_ids": []},
                {"id": "33333333-3333-3333-3333-333333333333", "name": "S8-16", "active": True, "ram_size": 16384, "block_ids": []},
            ]
            client.create_vm_results = [
                EosctlResult(
                    1,
                    None,
                    "",
                    "orgMemoryLimitReached",
                    error_kind="org_memory_limit",
                    status_code=422,
                    remaining_memory_gib=None,
                )
            ]
            engine = SniperEngine(
                cfg=cfg,
                paths=paths,
                client=client,
                notifier=FakeNotifier(cfg),
                store=StateStore(paths.provisioned_path),
            )
            engine._refresh_product_catalog()
            attempt_counter = [2]
            _, _, fail_reason, _ = engine.try_create_vm(
                cfg["blocks"][0],
                "eos-test-1",
                allow_fallback=True,
                max_attempts=3,
                attempt_counter=attempt_counter,
            )
            self.assertEqual(attempt_counter[0], 3)
            self.assertEqual(fail_reason, "org_memory_insufficient_here")
            self.assertNotEqual(fail_reason, "quota_exhausted")

            # Early stop via stop_event returns 'interrupted' (never 'quota_exhausted')
            engine.stop_event.set()
            _, _, fail_reason_stop, _ = engine.try_create_vm(cfg["blocks"][0], "eos-test-2", allow_fallback=True)
            self.assertEqual(fail_reason_stop, "interrupted")


if __name__ == "__main__":
    unittest.main()
