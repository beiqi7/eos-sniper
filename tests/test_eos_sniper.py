"""Automated unit tests for eos-sniper security, rate-limit, quota, and lifecycle controls."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from eos_sniper.config import (
    MIN_DIRECT_PROBE_INTERVAL_SEC,
    MIN_POLL_INTERVAL_SEC,
    append_block_to_config_file,
    apply_env_overrides,
    enforce_safety_bounds,
    load_config,
    normalize_config,
    redact_text,
    resolve_paths,
    validate_config,
)
from eos_sniper.engine import SingleInstanceLock, SniperEngine
from eos_sniper.eosctl import EosctlClient, EosctlResult, classify_error
from eos_sniper.notifier import Notifier
from eos_sniper.provisioner import StateStore, build_ssh_setup_script


class FakeEosctlClient(EosctlClient):
    """In-memory mock client that records all calls and simulates EOS API scenarios."""

    def __init__(self, tmpdir: Path, dry_run: bool = False) -> None:
        super().__init__(eosctl_config_dir=tmpdir / "eosctl-config", dry_run=dry_run)
        self.mutating_calls: list[list[str]] = []
        self.readonly_calls: list[list[str]] = []
        self.blocks_queue: list[EosctlResult] = []
        self.vms_data: list[dict[str, Any]] = []
        self.products_data: list[dict[str, Any]] = []
        self.create_vm_results: list[EosctlResult] = []

    def run_readonly(self, args: list[str], timeout: int = 45) -> EosctlResult:
        self.readonly_calls.append(list(args))
        if args[:3] == ["compute", "vm", "list"]:
            return EosctlResult(0, list(self.vms_data), "", "")
        if args[:3] == ["compute", "block", "list"]:
            if self.blocks_queue:
                return self.blocks_queue.pop(0)
            return EosctlResult(0, [], "", "")
        if args[:4] == ["compute", "product", "vm", "list"]:
            return EosctlResult(0, list(self.products_data), "", "")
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
        return EosctlResult(0, dry_run_data or {"id": "vm-1", "name": "eos-vm-1"}, "", "")


class FakeNotifier(Notifier):
    def __init__(self, cfg: dict[str, Any], dry_run: bool = False) -> None:
        super().__init__(cfg, dry_run=dry_run)
        self.messages: list[str] = []

    def send(self, text: str, force: bool = False) -> None:
        if not self.dry_run or force:
            self.messages.append(text)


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
                "authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestingOnly user@test"],
                "root_password": "",
                "allow_password_auth": False,
                "sshd_port": 22,
            },
            "notifications": {
                "include_password": False,
                "notify_on_start": False,
                "notify_on_stop": True,
            },
        }
    )


class TestSecurityAndConfig(unittest.TestCase):
    def test_ssh_setup_script_is_injection_safe(self) -> None:
        evil_pw = "abc'def\"$(id)`whoami`; rm -rf / #"
        pub_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestingOnly test@host"
        script = build_ssh_setup_script(
            authorized_keys=[pub_key],
            root_password=evil_pw,
            allow_password_auth=False,
            sshd_port=2222,
        )
        # Raw evil password must NEVER appear directly in the generated shell script
        self.assertNotIn("rm -rf", script)
        self.assertNotIn("$(id)", script)
        self.assertNotIn("`whoami`", script)
        # Base64 encoded payload must decode back to exact root:<evil_pw>\n
        expected_b64 = base64.b64encode(f"root:{evil_pw}\n".encode("utf-8")).decode("ascii")
        self.assertIn(expected_b64, script)
        self.assertIn("PermitRootLogin prohibit-password", script)
        self.assertIn("PasswordAuthentication no", script)
        self.assertIn("Port 2222", script)

    def test_rate_limit_floor_enforcement(self) -> None:
        cfg = make_valid_config()
        cfg["rate_limit"]["poll_interval_sec"] = 0.1
        cfg["rate_limit"]["direct_probe_interval_sec"] = 5.0
        cfg["rate_limit"]["jitter_ratio"] = 0.99
        warnings = enforce_safety_bounds(cfg)
        self.assertEqual(cfg["rate_limit"]["poll_interval_sec"], MIN_POLL_INTERVAL_SEC)
        self.assertEqual(cfg["rate_limit"]["direct_probe_interval_sec"], MIN_DIRECT_PROBE_INTERVAL_SEC)
        self.assertEqual(cfg["rate_limit"]["jitter_ratio"], 0.5)
        self.assertGreaterEqual(len(warnings), 3)

    def test_placeholder_detection_and_legacy_compat(self) -> None:
        example = json.loads((Path(__file__).resolve().parent.parent / "config.example.json").read_text(encoding="utf-8"))
        cfg = normalize_config(example)
        errors, _ = validate_config(cfg)
        self.assertTrue(any("image_id" in e for e in errors))
        self.assertTrue(any("products[0]" in e for e in errors))
        self.assertTrue(any("blocks[0]" in e for e in errors))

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
                "telegram_bot_token": "123456:FAKE_TOKEN",
                "telegram_chat_id": "987654321",
            }
        )
        errors, _ = validate_config(legacy)
        self.assertEqual(errors, [])
        self.assertEqual(legacy["ssh"]["root_password"], "StrongLegacyPassword123!")
        self.assertFalse(legacy["network"]["attach_ipv6"])
        self.assertFalse(legacy["notifications"]["include_password"])

    def test_secret_redaction(self) -> None:
        raw = "URLError https://api.telegram.org/bot123456:ABCDEF_SECRET_TOKEN/sendMessage failed with MySuperSecretPass"
        masked = redact_text(raw, ["MySuperSecretPass"])
        self.assertNotIn("ABCDEF_SECRET_TOKEN", masked)
        self.assertNotIn("MySuperSecretPass", masked)
        self.assertIn("***REDACTED***", masked)

    def test_append_block_does_not_leak_env_secrets_to_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            base_cfg = make_valid_config()
            paths.config_path.write_text(json.dumps(base_cfg), encoding="utf-8")
            os.chmod(paths.config_path, 0o600)

            old_pw = os.environ.get("EOS_SNIPER_ROOT_PASSWORD")
            try:
                os.environ["EOS_SNIPER_ROOT_PASSWORD"] = "EnvOnlySuperSecret!"
                loaded, _ = load_config(paths)
                self.assertEqual(loaded["ssh"]["root_password"], "EnvOnlySuperSecret!")

                append_block_to_config_file(
                    paths.config_path,
                    {
                        "name": "at-vie1-dc",
                        "block_id": "77777777-7777-7777-7777-777777777777",
                        "network_id": "88888888-8888-8888-8888-888888888888",
                        "acl_id": "",
                    },
                )
                on_disk = paths.config_path.read_text(encoding="utf-8")
                self.assertNotIn("EnvOnlySuperSecret!", on_disk)
                self.assertIn("at-vie1-dc", on_disk)
                self.assertEqual(stat.S_IMODE(paths.config_path.stat().st_mode), 0o600)
            finally:
                if old_pw is None:
                    os.environ.pop("EOS_SNIPER_ROOT_PASSWORD", None)
                else:
                    os.environ["EOS_SNIPER_ROOT_PASSWORD"] = old_pw


class TestErrorClassification(unittest.TestCase):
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

    def test_product_unavailable_fallback_and_quota_auto_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            cfg = make_valid_config()
            client = FakeEosctlClient(Path(td), dry_run=False)
            client.products_data = [
                {"id": "22222222-2222-2222-2222-222222222222", "name": "M8-32", "active": True, "ram_size": 32768, "block_ids": []},
                {"id": "33333333-3333-3333-3333-333333333333", "name": "S8-16", "active": True, "ram_size": 16384, "block_ids": []},
            ]
            # First call M8-32 -> productUnavailable; fallback S8-16 -> orgMemoryLimitReached(0) -> auto-stop!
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
            # Both primary (M8-32) and fallback (S8-16) were attempted, then stopped cleanly on quota exhaustion
            self.assertEqual(len(client.mutating_calls), 2)
            self.assertTrue(engine._is_product_on_cooldown("44444444-4444-4444-4444-444444444444", "22222222-2222-2222-2222-222222222222"))
            self.assertTrue(any("配额已满" in m for m in notifier.messages))

    def test_single_instance_lock_and_pause_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = resolve_paths(workdir=td)
            lock1 = SingleInstanceLock(paths.lock_path)
            lock2 = SingleInstanceLock(paths.lock_path)
            self.assertTrue(lock1.acquire())
            self.assertTrue(lock2.is_locked())
            self.assertFalse(lock2.acquire())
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
            # Only list_products & list_vms at init, zero list_blocks while paused
            block_polls = [c for c in client.readonly_calls if c[:3] == ["compute", "block", "list"]]
            self.assertEqual(block_polls, [])

    def test_cli_smoke(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        sniper = repo_root / "sniper.py"
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                [sys.executable, str(sniper), "--workdir", td, "init", "--from-example", "--force"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )
            self.assertIn("Created", res.stdout)
            self.assertTrue((Path(td) / "config.json").exists())

            # Pause & resume CLI
            subprocess.run([sys.executable, str(sniper), "--workdir", td, "pause", "--reason", "test"], check=True)
            self.assertTrue((Path(td) / ".sniper.paused").exists())
            subprocess.run([sys.executable, str(sniper), "--workdir", td, "resume"], check=True)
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
            self.assertIn("ExecStart=", svc.stdout)


if __name__ == "__main__":
    unittest.main()
