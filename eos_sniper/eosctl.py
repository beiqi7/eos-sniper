"""Wrapper around `eosctl` CLI with dry-run isolation and API error classification."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOG = logging.getLogger("eos-sniper")

REMAINING_MEM_RE = re.compile(r"remainingMemoryGib\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
RETRY_AFTER_RE = re.compile(r"retry[-_\s]?after\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
STATUS_CODE_RE = re.compile(r"status_code\s*[:│|]\s*([0-9]{3})", re.IGNORECASE)


@dataclass
class EosctlResult:
    returncode: int
    data: Any
    stdout: str
    stderr: str
    error_kind: str | None = None
    status_code: int | None = None
    retry_after_sec: float | None = None
    remaining_memory_gib: float | None = None
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def clean_stderr(stderr: str) -> str:
    lines = []
    for line in stderr.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("WARNING: storing token insecure") or s.startswith("Consider installing keyring"):
            continue
        lines.append(s)
    return " | ".join(lines)


def classify_error(
    returncode: int,
    data: Any,
    stderr: str,
) -> tuple[str | None, int | None, float | None, float | None]:
    """Classify eosctl failures into actionable control categories."""
    if returncode == 0:
        return None, None, None, None

    blob = f"{stderr} {data}"
    low = blob.lower()

    status_code: int | None = None
    m_status = STATUS_CODE_RE.search(blob)
    if m_status:
        try:
            status_code = int(m_status.group(1))
        except ValueError:
            status_code = None

    retry_after: float | None = None
    m_retry = RETRY_AFTER_RE.search(blob)
    if m_retry:
        try:
            retry_after = float(m_retry.group(1))
        except ValueError:
            retry_after = None

    rem_mem: float | None = None
    m_mem = REMAINING_MEM_RE.search(blob)
    if m_mem:
        try:
            rem_mem = float(m_mem.group(1))
        except ValueError:
            rem_mem = None

    if status_code == 429 or "429" in low or "too many requests" in low or "rate limit" in low:
        return "rate_limit", status_code or 429, retry_after, rem_mem

    if (
        status_code in (401, 403)
        or "unauthorized" in low
        or "unauthenticated" in low
        or "not logged in" in low
        or "invalid_client" in low
        or "invalid token" in low
        or "token expired" in low
        or "login required" in low
    ):
        return "auth_error", status_code, retry_after, rem_mem

    if "orgmemorylimitreached" in low or "not enough memory left in this organization" in low:
        return "org_memory_limit", status_code or 422, retry_after, rem_mem

    if "productunavailable" in low or "product is no longer available" in low:
        return "product_unavailable", status_code or 422, retry_after, rem_mem

    if (
        "createnotavailable" in low
        or "currently unavailable in this block" in low
        or status_code == 409
    ):
        return "block_unavailable", status_code or 409, retry_after, rem_mem

    if (
        "limitreached" in low
        or "quotaexceeded" in low
        or "quota exceeded" in low
        or "limit reached" in low
        or "maximum number of" in low
    ):
        return "quota_exceeded", status_code, retry_after, rem_mem

    return "unknown", status_code, retry_after, rem_mem


class EosctlClient:
    """Thin, testable wrapper over the `eosctl` binary with strict dry-run gating."""

    def __init__(
        self,
        eosctl_config_dir: Path,
        binary: str | None = None,
        dry_run: bool = False,
    ) -> None:
        self.eosctl_config_dir = eosctl_config_dir
        self.binary = binary or os.environ.get("EOS_SNIPER_EOSCTL_BIN", "eosctl")
        self.dry_run = dry_run

    def binary_path(self) -> str | None:
        return shutil.which(self.binary)

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["EOS_NO_TELEMETRY"] = "1"
        env["XDG_CONFIG_HOME"] = str(self.eosctl_config_dir)
        return env

    def _exec(self, args: list[str], timeout: int = 45) -> EosctlResult:
        self.eosctl_config_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.eosctl_config_dir, 0o700)
        except OSError:
            pass

        cmd = [self.binary] + list(args)
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=self._build_env(),
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            err = f"command timed out after {timeout}s: {' '.join(cmd)}"
            return EosctlResult(returncode=-1, data=None, stdout="", stderr=err, error_kind="timeout")
        except FileNotFoundError:
            err = f"eosctl binary not found: {self.binary}"
            return EosctlResult(returncode=-1, data=None, stdout="", stderr=err, error_kind="not_found")
        except Exception as exc:
            err = f"failed to invoke eosctl: {exc}"
            return EosctlResult(returncode=-1, data=None, stdout="", stderr=err, error_kind="exec_error")

        stdout = proc.stdout.strip()
        stderr_clean = clean_stderr(proc.stderr)
        parsed: Any = None
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = stdout

        kind, status_code, retry_after, rem_mem = classify_error(proc.returncode, parsed, stderr_clean)
        return EosctlResult(
            returncode=proc.returncode,
            data=parsed,
            stdout=stdout,
            stderr=stderr_clean,
            error_kind=kind,
            status_code=status_code,
            retry_after_sec=retry_after,
            remaining_memory_gib=rem_mem,
        )

    def run_readonly(self, args: list[str], timeout: int = 45) -> EosctlResult:
        return self._exec(args, timeout=timeout)

    def run_mutating(
        self,
        args: list[str],
        timeout: int = 60,
        description: str = "",
        dry_run_data: Any = None,
    ) -> EosctlResult:
        """All mutating API calls go through here so --dry-run can never mutate cloud state."""
        if self.dry_run:
            LOG.info("[DRY-RUN] Skipped mutating call (%s): %s %s", description or "mutate", self.binary, " ".join(args))
            return EosctlResult(
                returncode=0,
                data=dry_run_data,
                stdout="",
                stderr="",
                dry_run=True,
            )
        return self._exec(args, timeout=timeout)

    # ---- Read-only queries ----

    def version(self) -> EosctlResult:
        return self.run_readonly(["version"], timeout=10)

    def list_blocks(self) -> EosctlResult:
        return self.run_readonly(["compute", "block", "list", "-o", "json"], timeout=30)

    def list_vms(self) -> EosctlResult:
        return self.run_readonly(["compute", "vm", "list", "-o", "json"], timeout=30)

    def get_vm(self, vm_id: str) -> EosctlResult:
        return self.run_readonly(["compute", "vm", "get", vm_id, "-o", "json"], timeout=30)

    def list_products(self) -> EosctlResult:
        return self.run_readonly(["compute", "product", "vm", "list", "-o", "json"], timeout=30)

    def list_images(self) -> EosctlResult:
        return self.run_readonly(["compute", "vm", "image", "list", "-o", "json"], timeout=30)

    def list_networks(self) -> EosctlResult:
        return self.run_readonly(["compute", "network", "list", "-o", "json"], timeout=30)

    def get_network(self, network_id: str) -> EosctlResult:
        return self.run_readonly(["compute", "network", "get", network_id, "-o", "json"], timeout=30)

    def list_acl_rules(self) -> EosctlResult:
        return self.run_readonly(["compute", "network", "acl", "rule", "list", "-o", "json"], timeout=30)

    def list_public_ips(self) -> EosctlResult:
        return self.run_readonly(["compute", "network", "public-ip", "list", "-o", "json"], timeout=30)

    def get_public_ip(self, ip_id: str) -> EosctlResult:
        return self.run_readonly(["compute", "network", "public-ip", "get", ip_id, "-o", "json"], timeout=30)

    # ---- Mutating operations ----

    def create_network(self, block_id: str, name: str) -> EosctlResult:
        return self.run_mutating(
            ["compute", "network", "create", "--block-id", block_id, "--name", name, "-o", "json"],
            timeout=60,
            description=f"create network {name}",
            dry_run_data={"id": f"dryrun-net-{name}", "name": name, "block_id": block_id, "acl_ids": [], "status": "ready"},
        )

    def create_acl_rule(
        self,
        acl_id: str,
        name: str,
        action: str,
        protocol: str,
        destination_ports: list[str] | None = None,
    ) -> EosctlResult:
        args = [
            "compute", "network", "acl", "rule", "create",
            "--acl-id", acl_id,
            "--name", name,
            "--action", action,
            "--protocol", protocol,
        ]
        for port in destination_ports or []:
            args.extend(["--destination-ports", str(port)])
        args.extend(["-o", "json"])
        return self.run_mutating(args, timeout=45, description=f"create ACL rule {name}", dry_run_data={"id": "dryrun-acl"})

    def create_vm(
        self,
        block_id: str,
        product_id: str,
        image_id: str,
        network_id: str,
        disk_size_mb: int,
        name: str,
    ) -> EosctlResult:
        return self.run_mutating(
            [
                "compute", "vm", "create",
                "-B", block_id,
                "-P", product_id,
                "-I", image_id,
                "-N", network_id,
                "-S", str(disk_size_mb),
                "--name", name,
                "-o", "json",
            ],
            timeout=60,
            description=f"create VM {name}",
            dry_run_data={"id": f"dryrun-vm-{name}", "name": name, "block_id": block_id},
        )

    def create_public_ip(self, family: int, network_id: str, description: str) -> EosctlResult:
        return self.run_mutating(
            [
                "compute", "network", "public-ip", "create",
                "-F", str(family),
                "-N", network_id,
                "-D", description,
                "-o", "json",
            ],
            timeout=60,
            description=f"create public IPv{family} {description}",
            dry_run_data={"id": f"dryrun-ip{family}", "ip": "203.0.113.10" if family == 4 else "2001:db8::10", "status": "ready"},
        )

    def attach_public_ip(self, ip_id: str, vm_id: str) -> EosctlResult:
        return self.run_mutating(
            ["compute", "network", "public-ip", "attach-vm", ip_id, "-V", vm_id, "-o", "json"],
            timeout=45,
            description=f"attach IP {ip_id} to VM {vm_id}",
            dry_run_data={"ok": True},
        )

    def vm_exec(self, vm_id: str, command: str, timeout: int = 180) -> EosctlResult:
        return self.run_mutating(
            ["compute", "vm", "exec", "-F", "-I=false", vm_id, command],
            timeout=timeout,
            description=f"vm exec on {vm_id}",
            dry_run_data="active",
        )
