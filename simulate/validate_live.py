"""Single-command, guided live laboratory validation toolkit for Aegis v1.1.

Supports authorized Kali Linux + Metasploitable 2 isolated host-only labs:
- Automatically detects the lab route interface and verifies Suricata monitors it.
- Runs preflight checks for target reachability, collector health, SSH config,
  source/target clock alignment, timezone compatibility, and host alias mapping.
- Collects legitimate sudo/su passwords once via hidden input (in memory only;
  never hardcoded, passed on argv/env, printed, logged, or persisted).
- Runs independent scenarios without additional manual prompts during timed stages.
- Produces detailed automatic diagnostic reports on any unverified rule.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.request import ProxyHandler, build_opener

from config import ConfigError, load_config, validate_ssh_user
from engine.reconstruction_engine import get_target_host, normalize_host
from engine.time_utils import parse_timestamp_compat, to_comparable_timestamp

RULES: dict[str, str] = {
    "recon_only": "Standalone reconnaissance",
    "recon_to_bruteforce": "Reconnaissance and SSH failures",
    "recon_to_access": "Reconnaissance followed by SSH access",
    "brute_force_privesc": "SSH failures, login and sudo activity",
    "privesc_via_user_switch": "SSH login and user switching",
}
SCENARIO_ORDER = ("recon", "failures", "sudo", "switch")
PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_IFACE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:@-]+$")


class ValidationError(RuntimeError):
    """Raised when a preflight check or required lab condition fails."""


@dataclass(frozen=True)
class RouteInfo:
    source_ip: str
    interface: str


@dataclass(frozen=True)
class ClockCheckResult:
    local_utc: str
    remote_utc: str
    local_tz_offset: str
    remote_tz_offset: str
    remote_hostname: str
    skew_seconds: float
    rtt_seconds: float
    ok: bool
    warnings: list[str]
    issues: list[str]


def stage(number: int, title: str, purpose: str, expected: str) -> None:
    print(f"\n{'=' * 68}", flush=True)
    print(f" STAGE {number} — {title}", flush=True)
    print(f"{'=' * 68}", flush=True)
    print(f"  Purpose : {purpose}", flush=True)
    print(f"  Expected: {expected}", flush=True)


def parse_scenarios(raw: Optional[str], *, switch_only: bool = False) -> list[str]:
    """Return validated ordered scenario list."""
    if switch_only:
        return ["switch"]
    if raw is None or not raw.strip():
        return list(SCENARIO_ORDER)
    requested: list[str] = []
    for part in raw.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in SCENARIO_ORDER:
            raise ValidationError(
                f"Unknown scenario {name!r}. Choose from: {', '.join(SCENARIO_ORDER)}"
            )
        if name not in requested:
            requested.append(name)
    if not requested:
        raise ValidationError("Select at least one validation scenario.")
    return [s for s in SCENARIO_ORDER if s in requested]


def expected_rules_for_scenarios(scenarios: Sequence[str]) -> list[str]:
    """Compute which detection rules are testable for the selected scenarios."""
    selected = set(scenarios)
    expected: list[str] = []
    if "recon" in selected:
        expected.append("recon_only")
    if "recon" in selected and "failures" in selected:
        expected.append("recon_to_bruteforce")
    if "recon" in selected and "sudo" in selected:
        expected.append("recon_to_access")
    if "failures" in selected and "sudo" in selected:
        expected.append("brute_force_privesc")
    if "switch" in selected:
        expected.append("privesc_via_user_switch")
    return expected


def local_route_info(target: str) -> RouteInfo:
    """Resolve direct private lab route returning `(source_ip, interface)`."""
    try:
        address = ipaddress.IPv4Address(target)
    except (ValueError, TypeError) as exc:
        raise ValidationError(
            "Set AEGIS_TARGET_HOST to the lab VM's private IPv4 address."
        ) from exc
    if not any(address in network for network in PRIVATE_NETS):
        raise ValidationError("Only a private IPv4 lab target is supported.")
    routes = json.loads(
        subprocess.check_output(
            ["ip", "-j", "route", "get", str(address)], text=True, timeout=5
        )
    )
    if not routes:
        raise ValidationError("Could not determine route to lab target.")
    route = routes[0]
    source = route.get("prefsrc") or route.get("src")
    iface = route.get("dev")
    if (
        route.get("gateway")
        or not iface
        or iface == "lo"
        or not source
        or source == target
    ):
        raise ValidationError(
            "Target must be directly reachable on the isolated lab network."
        )
    return RouteInfo(source_ip=str(source), interface=str(iface))


def local_source(target: str) -> str:
    """Backward-compatible wrapper returning only the direct source IPv4 address."""
    return local_route_info(target).source_ip


def _extract_suricata_interfaces(cmd_line: str) -> list[str]:
    """Extract monitored interface names from a Suricata command line."""
    tokens = cmd_line.split()
    interfaces: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-i" and idx + 1 < len(tokens):
            interfaces.append(tokens[idx + 1].strip())
            idx += 2
            continue
        if tok.startswith("-i") and len(tok) > 2:
            interfaces.append(tok[2:].strip())
        elif tok.startswith("--af-packet="):
            interfaces.append(tok.split("=", 1)[1].strip())
        elif tok.startswith("--pcap="):
            interfaces.append(tok.split("=", 1)[1].strip())
        idx += 1
    return [i for i in interfaces if i and _IFACE_TOKEN_RE.match(i)]


def check_suricata_interface(
    interface: str,
    *,
    suricata_log_path: Optional[Path] = None,
) -> list[str]:
    """Verify a running Suricata process is actively monitoring `interface`."""
    warnings: list[str] = []
    try:
        output = subprocess.check_output(
            ["ps", "-eo", "args="], text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValidationError(
            f"Unable to inspect running Suricata processes: {exc}"
        ) from exc

    suricata_lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip() and "suricata" in line.lower() and "grep" not in line.lower()
    ]
    # Keep only actual suricata executable invocations (avoid editors/python scripts).
    suricata_procs = []
    for line in suricata_lines:
        first = Path(line.split()[0]).name.lower()
        if first == "suricata":
            suricata_procs.append(line)

    if not suricata_procs:
        raise ValidationError(
            f"No running Suricata process detected. Start Suricata monitoring "
            f"interface '{interface}' before running live validation."
        )

    monitored: list[str] = []
    for proc_line in suricata_procs:
        monitored.extend(_extract_suricata_interfaces(proc_line))

    if interface not in monitored:
        found = ", ".join(sorted(set(monitored))) if monitored else "none detected"
        raise ValidationError(
            f"Suricata is running, but does not appear to monitor target route "
            f"interface '{interface}' (monitored: {found}). Restart Suricata with "
            f"'-i {interface}' and retry."
        )

    if suricata_log_path is not None and not Path(suricata_log_path).exists():
        warnings.append(
            f"Configured Suricata log path '{suricata_log_path}' does not exist locally "
            "(verify permissions or wait for first alert)."
        )
    return warnings


def check_target_reachable(host: str, port: int, timeout: int = 5) -> None:
    """Confirm TCP connectivity to the target SSH port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return
    except OSError as exc:
        raise ValidationError(
            f"Target {host}:{port} is unreachable over TCP: {exc}"
        ) from exc


def _local_tz_offset_str() -> str:
    offset = datetime.now().astimezone().strftime("%z")
    return offset or "+0000"


def check_clock_and_timezone(
    cfg: Any,
    base_ssh_cmd: list[str],
    destination: str,
    *,
    max_skew_seconds: float = 5.0,
) -> ClockCheckResult:
    """Compare local and remote UTC clocks, timezone offsets, and auth.log hostname."""
    remote_script = "date -u +%s && date +%z && hostname"
    cmd = base_ssh_cmd + [
        "-i",
        str(cfg.ssh_key_path),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "--",
        destination,
        remote_script,
    ]
    t0 = time.time()
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15
    )
    t1 = time.time()
    if proc.returncode != 0:
        err = " ".join((proc.stderr or "").strip().split())[:200]
        raise ValidationError(
            f"Preflight SSH check failed (exit {proc.returncode}): {err or 'check key/known_hosts'}"
        )

    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if len(lines) < 3:
        raise ValidationError(
            "Unexpected output from remote clock/hostname preflight check."
        )
    try:
        remote_epoch = float(lines[0])
    except ValueError as exc:
        raise ValidationError(
            f"Could not parse remote UTC epoch timestamp: {lines[0]!r}"
        ) from exc

    remote_tz = lines[1]
    remote_hostname = lines[2].split(".")[0].strip()
    rtt = max(0.0, t1 - t0)
    local_mid = (t0 + t1) / 2.0
    skew = remote_epoch - local_mid
    local_tz = _local_tz_offset_str()

    warnings: list[str] = []
    issues: list[str] = []

    if abs(skew) > max_skew_seconds:
        direction = "ahead of" if skew > 0 else "behind"
        issues.append(
            f"Target clock is {abs(skew):.1f}s {direction} local clock "
            f"(max allowed skew: {max_skew_seconds:.1f}s). Synchronize clocks "
            f"between Kali and {cfg.target_host} before running cross-source scenarios."
        )

    # Classic auth.log timestamps lack explicit timezone offsets; mismatch breaks
    # naive cross-source comparison even when UTC epochs match.
    if remote_tz != local_tz and not getattr(cfg, "source_timezone", None):
        issues.append(
            f"Local timezone ({local_tz}) differs from target timezone ({remote_tz}) "
            "and AEGIS_SOURCE_TIMEZONE is not set. Align VM timezones or configure "
            "AEGIS_SOURCE_TIMEZONE before running cross-source scenarios."
        )
    elif remote_tz != local_tz:
        warnings.append(
            f"Local timezone ({local_tz}) differs from target timezone ({remote_tz}); "
            f"AEGIS_SOURCE_TIMEZONE={cfg.source_timezone} is configured."
        )

    aliased = cfg.host_aliases.get(cfg.target_host.lower())
    if not aliased:
        issues.append(
            f"AEGIS_HOST_ALIASES does not map {cfg.target_host} to its auth.log hostname "
            f"(target reported '{remote_hostname}')."
        )
    elif aliased.lower() != remote_hostname.lower():
        warnings.append(
            f"AEGIS_HOST_ALIASES maps {cfg.target_host} -> '{aliased}', while target "
            f"reported hostname '{remote_hostname}'. Confirm auth.log uses '{aliased}'."
        )

    local_utc_str = datetime.fromtimestamp(local_mid, tz=timezone.utc).isoformat()
    remote_utc_str = datetime.fromtimestamp(remote_epoch, tz=timezone.utc).isoformat()

    return ClockCheckResult(
        local_utc=local_utc_str,
        remote_utc=remote_utc_str,
        local_tz_offset=local_tz,
        remote_tz_offset=remote_tz,
        remote_hostname=remote_hostname,
        skew_seconds=round(skew, 3),
        rtt_seconds=round(rtt, 3),
        ok=len(issues) == 0,
        warnings=warnings,
        issues=issues,
    )


class Api:
    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = build_opener(ProxyHandler({}))

    def get(self, path: str) -> Any:
        with self.opener.open(self.base + "/api/" + path, timeout=5) as response:
            return json.load(response)

    def rows(self, path: str) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for offset in range(0, 5000, 500):
            page = self.get(f"{path}?limit=500&offset={offset}")
            result.extend(page)
            if len(page) < 500:
                return result
        raise ValidationError(
            "Too much history for a reliable run; use fresh test storage."
        )

    def healthy(self) -> dict[str, Any]:
        status = self.get("status")
        if (
            status.get("mode") != "live"
            or status.get("status") != "running"
            or any(
                status.get("collectors", {}).get(name, {}).get("status") != "running"
                for name in ("auth_reader", "suricata_reader", "engine")
            )
        ):
            raise ValidationError(
                "Live Aegis and all three collectors (auth_reader, suricata_reader, engine) "
                "must be running and healthy."
            )
        return status


def wait_for(check: Callable[[], Any], timeout: float, label: str) -> Any:
    print(f"  Waiting for Aegis: {label}...", flush=True)
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= deadline:
            return None
        time.sleep(2)


def ssh_base(cfg: Any) -> list[str]:
    cmd = [
        "ssh",
        "-F",
        "/dev/null",
        "-p",
        str(cfg.ssh_port),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"ConnectTimeout={cfg.ssh_connect_timeout}",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ControlMaster=no",
    ]
    if cfg.ssh_known_hosts_path:
        cmd += ["-o", f"UserKnownHostsFile={cfg.ssh_known_hosts_path}"]
    if cfg.ssh_legacy_algorithms:
        cmd += [
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "-o",
            "PubkeyAcceptedAlgorithms=+ssh-rsa",
        ]
    return cmd


def collect_lab_credentials(
    scenarios: Sequence[str],
    ssh_user: str,
    switch_account: str,
    *,
    prompt_fn: Callable[[str], str] = getpass.getpass,
) -> dict[str, Optional[str]]:
    """Collect legitimate lab passwords once using hidden input (in memory only)."""
    creds: dict[str, Optional[str]] = {"sudo_password": None, "switch_password": None}
    print("\nCredential setup (hidden input; kept in memory only, never logged or saved):")
    if "sudo" in scenarios:
        pw = prompt_fn(f"  Authorized sudo password for '{ssh_user}': ")
        if not pw:
            raise ValidationError("A non-empty sudo password is required for the sudo scenario.")
        creds["sudo_password"] = pw
    if "switch" in scenarios:
        pw = prompt_fn(f"  Authorized password for su target '{switch_account}': ")
        if not pw:
            raise ValidationError(
                f"A non-empty password is required to switch to '{switch_account}'."
            )
        creds["switch_password"] = pw
    return creds


def known_invalid_test(base: list[str], destination: str) -> None:
    """Exactly five intentionally invalid attempts using one generated marker."""
    with tempfile.TemporaryDirectory(prefix="aegis-invalid-") as tmp:
        helper = Path(tmp) / "askpass"
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$AEGIS_INVALID_TEST_VALUE"\n')
        helper.chmod(0o700)
        env = dict(
            os.environ,
            SSH_ASKPASS=str(helper),
            SSH_ASKPASS_REQUIRE="force",
            DISPLAY="aegis-test",
            AEGIS_INVALID_TEST_VALUE="aegis-invalid-" + secrets.token_hex(16),
        )
        args = base + [
            "-o",
            "BatchMode=no",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
            "--",
            destination,
            "true",
        ]
        for i in range(1, 6):
            attempt = subprocess.run(
                args,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                timeout=20,
            )
            if (
                attempt.returncode != 255
                or "permission denied" not in attempt.stderr.lower()
            ):
                raise ValidationError(
                    "Expected SSH rejection did not occur. Stopping; check lab SSH setup."
                )
            print(f"  Authentication rejection {i}/5 received.", flush=True)
            time.sleep(2)


def run_sudo_over_ssh(
    cfg: Any, base: list[str], destination: str, password: str
) -> bool:
    """Run authorized `sudo -S whoami` without putting the password in argv/env/output."""
    args = base + [
        "-i",
        str(cfg.ssh_key_path),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "--",
        destination,
        "sleep 1; sudo -S -p '' whoami; rc=$?; sleep 1; exit \"$rc\"",
    ]
    proc = subprocess.run(
        args,
        input=password + "\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
    )
    if proc.returncode == 255:
        raise ValidationError(
            "SSH connection or host verification failed during sudo stage."
        )
    out = (proc.stdout or "").strip().splitlines()
    return proc.returncode == 0 and any(line.strip() == "root" for line in out)


def run_su_over_ssh(
    cfg: Any,
    base: list[str],
    destination: str,
    switch_account: str,
    password: str,
    timeout_seconds: float = 25.0,
) -> bool:
    """Run authorized `su <account> -c whoami` over a POSIX PTY (no password echoed)."""
    import pty
    import select

    args = base + [
        "-tt",
        "-i",
        str(cfg.ssh_key_path),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "--",
        destination,
        f"sleep 1; su {switch_account} -c whoami; rc=$?; sleep 1; exit \"$rc\"",
    ]
    master_fd, slave_fd = pty.openpty()
    proc = None
    captured = bytearray()
    sent_password = False
    deadline = time.monotonic() + timeout_seconds

    try:
        proc = subprocess.Popen(
            args,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        while time.monotonic() < deadline:
            ready, _, _ = select.select([master_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                captured.extend(chunk)
                if not sent_password and b"password" in bytes(captured).lower():
                    os.write(master_fd, (password + "\n").encode("utf-8"))
                    sent_password = True
            elif proc.poll() is not None:
                break

        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            return False

        if proc.returncode == 255:
            raise ValidationError(
                "SSH connection or host verification failed during user-switch stage."
            )
        text = bytes(captured).decode("utf-8", errors="replace")
        return proc.returncode == 0 and switch_account in [
            ln.strip() for ln in text.splitlines()
        ]
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass


def authorized_session(
    cfg: Any, base: list[str], destination: str, command: str
) -> bool:
    """Interactive SSH session helper retained for compatibility."""
    args = base + [
        "-tt",
        "-i",
        str(cfg.ssh_key_path),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "--",
        destination,
        command,
    ]
    result = subprocess.run(args).returncode
    if result == 255:
        raise ValidationError(
            "SSH connection or host verification failed. Check the displayed SSH error."
        )
    return result == 0


def authorized_with_retry(
    action: Callable[[], bool], label: str, max_attempts: int = 3
) -> bool:
    """Retry a legitimate, interactive action only at the operator's request."""
    for attempt in range(1, max_attempts + 1):
        if action():
            return True
        print(
            f"  {label} did not complete successfully (attempt {attempt}/{max_attempts}).",
            flush=True,
        )
        if attempt == max_attempts:
            break
        while True:
            choice = (
                input(
                    "  Press ENTER to retry with your authorized credentials, or S to skip: "
                )
                .strip()
                .lower()
            )
            if choice in ("", "s"):
                break
            print("  Press ENTER to retry or type S to skip.")
        if choice == "s":
            break
    print(
        f"  {label} not completed. Continuing; any genuine evidence will still be checked.",
        flush=True,
    )
    return False


def _safe_delta_seconds(
    earlier_ts: Optional[str],
    later_ts: Optional[str],
    source_timezone: Optional[str],
) -> Optional[float]:
    if not earlier_ts or not later_ts:
        return None
    try:
        t1 = to_comparable_timestamp(
            parse_timestamp_compat(earlier_ts), source_timezone=source_timezone
        )
        t2 = to_comparable_timestamp(
            parse_timestamp_compat(later_ts), source_timezone=source_timezone
        )
        if (t1.tzinfo is None) != (t2.tzinfo is None):
            return None
        return round((t2 - t1).total_seconds(), 3)
    except (TypeError, ValueError):
        return None


def build_diagnostic_report(
    *,
    expected_rules: Sequence[str],
    detected: Mapping[str, str],
    fresh_events: Sequence[Mapping[str, Any]],
    expected_source: str,
    expected_target: str,
    host_aliases: Mapping[str, str],
    source_timezone: Optional[str] = None,
    clock_check: Optional[ClockCheckResult] = None,
) -> dict[str, Any]:
    """Produce a credential-free diagnostic report explaining unverified rules."""
    counts_by_type: dict[str, int] = {}
    timestamps_by_type: dict[str, list[str]] = {}
    sources_observed: set[str] = set()
    raw_hosts: set[str] = set()
    normalized_hosts: set[str] = set()

    for ev in fresh_events:
        etype = str(ev.get("event_type") or "UNKNOWN")
        counts_by_type[etype] = counts_by_type.get(etype, 0) + 1
        ts = ev.get("timestamp")
        if ts:
            timestamps_by_type.setdefault(etype, []).append(str(ts))
        if ev.get("source_ip"):
            sources_observed.add(str(ev["source_ip"]))
        host_val = ev.get("dest_ip") or ev.get("host")
        if host_val:
            raw_hosts.add(str(host_val))
            norm = get_target_host(ev, host_aliases)
            if norm:
                normalized_hosts.add(norm)

    for etype in timestamps_by_type:
        timestamps_by_type[etype].sort()

    recon_ts = sorted(
        timestamps_by_type.get("PORT_SCAN", [])
        + timestamps_by_type.get("SERVICE_PROBE", [])
    )
    fail_ts = timestamps_by_type.get("SSH_FAILED_LOGIN", [])
    login_ts = timestamps_by_type.get("SSH_SUCCESS_LOGIN", [])
    sudo_ts = timestamps_by_type.get("SUDO_EXECUTION", [])
    switch_ts = timestamps_by_type.get("USER_SWITCH", [])

    time_diffs: dict[str, Optional[float]] = {
        "recon_to_first_failure_seconds": _safe_delta_seconds(
            recon_ts[0] if recon_ts else None,
            fail_ts[0] if fail_ts else None,
            source_timezone,
        ),
        "recon_to_first_login_seconds": _safe_delta_seconds(
            recon_ts[0] if recon_ts else None,
            login_ts[0] if login_ts else None,
            source_timezone,
        ),
        "first_failure_to_sudo_seconds": _safe_delta_seconds(
            fail_ts[0] if fail_ts else None,
            sudo_ts[0] if sudo_ts else None,
            source_timezone,
        ),
        "last_login_to_switch_seconds": _safe_delta_seconds(
            login_ts[-1] if login_ts else None,
            switch_ts[0] if switch_ts else None,
            source_timezone,
        ),
    }

    rule_diagnostics: list[dict[str, Any]] = []
    for rule in expected_rules:
        if rule in detected:
            continue
        reasons: list[str] = []
        matched_conditions: dict[str, bool] = {}

        if rule == "recon_only":
            has_recon = bool(recon_ts)
            matched_conditions["recon_event_present"] = has_recon
            if not has_recon:
                reasons.append("missing_recon_events")
        elif rule == "recon_to_bruteforce":
            has_recon = bool(recon_ts)
            has_fails = len(fail_ts) >= 3
            delta = time_diffs["recon_to_first_failure_seconds"]
            matched_conditions["recon_event_present"] = has_recon
            matched_conditions["min_3_failed_logins"] = has_fails
            matched_conditions["chronological_and_within_600s"] = (
                delta is not None and 0 < delta <= 600
            )
            if not has_recon:
                reasons.append("missing_recon_events")
            if not has_fails:
                reasons.append("insufficient_failed_logins")
            if has_recon and has_fails:
                if delta is None:
                    reasons.append("timestamp_incompatible")
                elif delta <= 0:
                    reasons.append("clock_skew_or_reversed_order")
                elif delta > 600:
                    reasons.append("window_exceeded")
        elif rule == "recon_to_access":
            has_recon = bool(recon_ts)
            has_login = bool(login_ts)
            delta = time_diffs["recon_to_first_login_seconds"]
            matched_conditions["recon_event_present"] = has_recon
            matched_conditions["ssh_success_login_present"] = has_login
            matched_conditions["chronological_and_within_600s"] = (
                delta is not None and 0 < delta <= 600
            )
            if not has_recon:
                reasons.append("missing_recon_events")
            if not has_login:
                reasons.append("missing_ssh_success_login")
            if has_recon and has_login:
                if delta is None:
                    reasons.append("timestamp_incompatible")
                elif delta <= 0:
                    reasons.append("clock_skew_or_reversed_order")
                elif delta > 600:
                    reasons.append("window_exceeded")
        elif rule == "brute_force_privesc":
            has_fails = len(fail_ts) >= 5
            has_login = bool(login_ts)
            has_sudo = bool(sudo_ts)
            delta = time_diffs["first_failure_to_sudo_seconds"]
            matched_conditions["min_5_failed_logins"] = has_fails
            matched_conditions["ssh_success_login_present"] = has_login
            matched_conditions["sudo_execution_present"] = has_sudo
            if not has_fails:
                reasons.append("insufficient_failed_logins")
            if not has_login or not has_sudo:
                reasons.append("missing_login_or_sudo")
            if delta is not None and delta > 300:
                reasons.append("window_exceeded")
            if not reasons:
                reasons.append("account_or_session_continuity_not_satisfied")
        elif rule == "privesc_via_user_switch":
            has_login = bool(login_ts)
            has_switch = bool(switch_ts)
            delta = time_diffs["last_login_to_switch_seconds"]
            matched_conditions["ssh_success_login_present"] = has_login
            matched_conditions["user_switch_present"] = has_switch
            if not has_login or not has_switch:
                reasons.append("missing_login_or_user_switch")
            if delta is not None and delta > 300:
                reasons.append("window_exceeded")
            if not reasons:
                reasons.append("session_validity_not_satisfied")

        expected_norm = normalize_host(expected_target, host_aliases)
        if expected_norm and normalized_hosts and expected_norm not in normalized_hosts:
            reasons.append("host_alias_mismatch")
        if sources_observed and expected_source not in sources_observed:
            reasons.append("source_ip_mismatch")
        if not reasons:
            reasons.append("incident_not_emitted_by_engine")

        rule_diagnostics.append(
            {
                "rule_id": rule,
                "name": RULES.get(rule, rule),
                "reasons": reasons,
                "matched_conditions": matched_conditions,
            }
        )

    return {
        "expected_source_ip": expected_source,
        "observed_source_ips": sorted(sources_observed),
        "expected_target_host": expected_target,
        "raw_hosts_observed": sorted(raw_hosts),
        "normalized_hosts_observed": sorted(normalized_hosts),
        "event_counts": dict(sorted(counts_by_type.items())),
        "timestamps_summary": {
            k: {"first": v[0], "last": v[-1], "count": len(v)}
            for k, v in sorted(timestamps_by_type.items())
        },
        "time_differences": time_diffs,
        "clock_check": (
            {
                "local_utc": clock_check.local_utc,
                "remote_utc": clock_check.remote_utc,
                "local_tz_offset": clock_check.local_tz_offset,
                "remote_tz_offset": clock_check.remote_tz_offset,
                "skew_seconds": clock_check.skew_seconds,
                "remote_hostname": clock_check.remote_hostname,
                "issues": list(clock_check.issues),
                "warnings": list(clock_check.warnings),
            }
            if clock_check is not None
            else None
        ),
        "unverified_rules": rule_diagnostics,
    }


def format_diagnostic_report(report: Mapping[str, Any]) -> str:
    """Format diagnostic dictionary into concise readable lines for the operator."""
    lines = ["", "=" * 68, " DIAGNOSTIC REPORT (Unverified Rules)", "=" * 68]
    lines.append(
        f"  Expected source : {report['expected_source_ip']} "
        f"| Observed: {', '.join(report['observed_source_ips']) or 'none'}"
    )
    lines.append(
        f"  Expected target : {report['expected_target_host']} "
        f"| Normalized: {', '.join(report['normalized_hosts_observed']) or 'none'} "
        f"(raw: {', '.join(report['raw_hosts_observed']) or 'none'})"
    )
    lines.append(f"  Event counts    : {json.dumps(report['event_counts'])}")
    cc = report.get("clock_check")
    if cc:
        lines.append(
            f"  Clock check     : skew={cc['skew_seconds']}s "
            f"(local tz {cc['local_tz_offset']}, remote tz {cc['remote_tz_offset']})"
        )
    for key, val in (report.get("time_differences") or {}).items():
        if val is not None:
            lines.append(f"  Time diff       : {key} = {val}s")
    for item in report.get("unverified_rules") or []:
        lines.append(
            f"  - {item['rule_id']}: {', '.join(item['reasons'])} "
            f"| conditions={json.dumps(item['matched_conditions'])}"
        )
    return "\n".join(lines)


def confirm_start() -> None:
    input(
        "Press ENTER to confirm this is your isolated authorized lab and begin (Ctrl+C to cancel): "
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenarios",
        default=None,
        help="Comma-separated subset of scenarios to run: recon,failures,sudo,switch.",
    )
    parser.add_argument(
        "--switch-only",
        action="store_true",
        help="Alias for --scenarios switch.",
    )
    parser.add_argument(
        "--switch-account",
        default="root",
        help="Authorized destination account for su (default: root).",
    )
    parser.add_argument(
        "--max-clock-skew",
        type=float,
        default=5.0,
        help="Maximum allowed local vs target clock skew in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional path to save a credential-free JSON summary/diagnostic report.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    detected: dict[str, str] = {}
    suppressed_info: dict[str, list[str]] = {}
    completed = False
    clock_check: Optional[ClockCheckResult] = None
    expected: list[str] = []
    fresh_snapshot: list[dict[str, Any]] = []
    source = ""
    target = ""
    cfg = None
    creds: dict[str, Optional[str]] = {"sudo_password": None, "switch_password": None}
    diagnostic: Optional[dict[str, Any]] = None

    try:
        scenarios = parse_scenarios(args.scenarios, switch_only=args.switch_only)
        expected = expected_rules_for_scenarios(scenarios)
        if not (0.1 <= args.max_clock_skew <= 60.0):
            raise ValidationError("--max-clock-skew must be between 0.1 and 60.0 seconds.")

        cfg = load_config().validate_live_ssh().validate_live_suricata()
        validate_ssh_user(args.switch_account)
        if "switch" in scenarios and args.switch_account == cfg.ssh_user:
            raise ValidationError("Switch destination must differ from the login account.")
        if not cfg.ssh_key_path.is_file():
            raise ValidationError("The configured lab SSH key is missing.")

        required_tools = ["ip", "ssh"]
        if "recon" in scenarios:
            required_tools.extend(["ps", "nmap"])
        for tool in required_tools:
            if shutil.which(tool) is None:
                raise ValidationError(f"Required executable not found: {tool}")

        route = local_route_info(cfg.target_host)
        source = route.source_ip
        target = cfg.host_aliases.get(cfg.target_host.lower(), cfg.target_host.lower())

        print("\nAEGIS v1.1 | GUIDED LIVE LAB VALIDATION")
        print(
            f"Target: {cfg.target_host} ({target}) | Source: {source} "
            f"| Interface: {route.interface} | Account: {cfg.ssh_user}"
        )
        print(f"Scenarios: {', '.join(scenarios)}")
        print(f"Dashboard: http://127.0.0.1:{cfg.port}")

        # Preflight 1: Suricata monitoring target route interface (when recon runs)
        if "recon" in scenarios:
            suricata_warnings = check_suricata_interface(
                route.interface, suricata_log_path=cfg.suricata_log_path
            )
            for w in suricata_warnings:
                print(f"  [WARN] {w}", flush=True)
            print(f"  [OK] Suricata monitoring interface '{route.interface}'.", flush=True)

        # Preflight 2: Target reachability
        check_target_reachable(cfg.target_host, cfg.ssh_port, timeout=cfg.ssh_connect_timeout)
        print(f"  [OK] Target {cfg.target_host}:{cfg.ssh_port} reachable.", flush=True)

        # Preflight 3: Collector health
        api = Api(cfg.port)
        api.healthy()
        print("  [OK] Live Aegis API and all three collectors healthy.", flush=True)

        # Preflight 4: SSH, clock alignment, timezone compatibility, host alias
        destination = f"{cfg.ssh_user}@{cfg.target_host}"
        base = ssh_base(cfg)
        clock_check = check_clock_and_timezone(
            cfg, base, destination, max_skew_seconds=args.max_clock_skew
        )
        for w in clock_check.warnings:
            print(f"  [WARN] {w}", flush=True)
        if not clock_check.ok:
            raise ValidationError(
                "Preflight clock/timezone/alias check failed:\n  - "
                + "\n  - ".join(clock_check.issues)
            )
        print(
            f"  [OK] Clock skew {clock_check.skew_seconds:+.2f}s "
            f"(local {clock_check.local_tz_offset}, remote {clock_check.remote_tz_offset}, "
            f"host '{clock_check.remote_hostname}').",
            flush=True,
        )

        print("\nOnly use your own isolated host-only VM. No wordlists, no stored passwords.")
        confirm_start()

        if "sudo" in scenarios or "switch" in scenarios:
            creds = collect_lab_credentials(
                scenarios, cfg.ssh_user, args.switch_account
            )

        baseline_events = {e["event_id"] for e in api.rows("events")}
        baseline_incidents = {i["id"] for i in api.rows("incidents")}
        timeout = min(45, max(20, cfg.engine_interval_seconds * 2 + 5))

        def all_fresh_events() -> list[dict[str, Any]]:
            return [
                e for e in api.rows("events") if e.get("event_id") not in baseline_events
            ]

        def fresh_events(
            event_type: str, *, account: Optional[str] = None
        ) -> list[dict[str, Any]]:
            return [
                e
                for e in all_fresh_events()
                if e.get("event_type") == event_type
                and e.get("source_ip") == source
                and get_target_host(e, cfg.host_aliases) == target
                and (account is None or e.get("user") == account)
            ]

        def new_incidents() -> None:
            api.healthy()
            for item in api.rows("incidents"):
                rule = item.get("chain_id")
                if (
                    rule not in expected
                    or rule in detected
                    or item["id"] in baseline_incidents
                ):
                    continue
                if item.get("target_host") != target or item.get("source_ip") != source:
                    continue
                detail = api.get("incidents/" + item["id"])
                evidence = detail.get("events") or []
                if not evidence or any(
                    not e.get("event_id") or e["event_id"] in baseline_events
                    for e in evidence
                ):
                    continue
                if rule in ("brute_force_privesc", "privesc_via_user_switch"):
                    if not any(
                        e.get("event_type") == "SSH_SUCCESS_LOGIN"
                        and e.get("user") == cfg.ssh_user
                        for e in evidence
                    ):
                        continue
                if rule == "privesc_via_user_switch":
                    if not any(
                        e.get("event_type") == "USER_SWITCH"
                        and e.get("user") == cfg.ssh_user
                        and e.get("target_user") == args.switch_account
                        for e in evidence
                    ):
                        continue
                detected[rule] = item["id"]
                print(f"  PASS: {RULES[rule]} ({item['id']})", flush=True)

            # Check if a previously verified recon_only was legitimately suppressed.
            if "recon_only" in detected:
                try:
                    rec = api.get("incidents/" + detected["recon_only"])
                    if rec.get("suppressed"):
                        suppressed_info["recon_only"] = list(rec.get("suppressed_by") or [])
                except Exception:
                    pass

        def expect(rules: Sequence[str]) -> None:
            if not rules:
                return
            def check() -> bool:
                new_incidents()
                return all(r in detected for r in rules)
            if not wait_for(check, timeout, ", ".join(RULES[r] for r in rules)):
                print("  Not yet confirmed; diagnostics will be generated below.", flush=True)

        step_num = 0
        if "recon" in scenarios:
            step_num += 1
            stage(
                step_num,
                "Reconnaissance",
                "Run a bounded Nmap service scan to generate real Suricata evidence.",
                "PORT_SCAN or SERVICE_PROBE event and standalone reconnaissance incident.",
            )
            try:
                scan = subprocess.run(
                    ["nmap", "-n", "-sT", "-sV", "--top-ports", "25", cfg.target_host],
                    timeout=120,
                )
                if scan.returncode:
                    print("  Scan returned non-zero status; checking collected evidence.")
            except subprocess.TimeoutExpired:
                print("  Scan timed out; checking collected evidence.")
            expect(["recon_only"])

        if "failures" in scenarios:
            step_num += 1
            stage(
                step_num,
                "Controlled authentication failures",
                "Send exactly five intentionally invalid SSH requests (no wordlists).",
                "Five SSH_FAILED_LOGIN records for the same account"
                + (" and recon_to_bruteforce." if "recon" in scenarios else "."),
            )
            known_invalid_test(base, destination)
            count = lambda: len(fresh_events("SSH_FAILED_LOGIN", account=cfg.ssh_user))
            if not wait_for(lambda: count() >= 5, timeout, "five normalized failed logins"):
                print(f"  Observed {count()}/5 failed login records.")
            expect([r for r in ("recon_to_bruteforce",) if r in expected])

        if "sudo" in scenarios:
            step_num += 1
            stage(
                step_num,
                "Authorized login and sudo",
                "Authenticate via SSH key and execute `sudo whoami` using pre-entered password.",
                "SSH_SUCCESS_LOGIN, SUDO_EXECUTION"
                + (
                    ", recon_to_access, brute_force_privesc."
                    if "recon" in scenarios and "failures" in scenarios
                    else "."
                ),
            )
            ok = run_sudo_over_ssh(cfg, base, destination, creds["sudo_password"] or "")
            print(
                f"  sudo stage command result: {'OK' if ok else 'FAILED'}",
                flush=True,
            )
            expect([r for r in ("recon_to_access", "brute_force_privesc") if r in expected])
            time.sleep(2)

        if "switch" in scenarios:
            step_num += 1
            stage(
                step_num,
                "Authorized user switch",
                f"Open a separate SSH session as {cfg.ssh_user} and run `su {args.switch_account} -c whoami`.",
                "Fresh SSH_SUCCESS_LOGIN, USER_SWITCH, and privesc_via_user_switch.",
            )
            ok = run_su_over_ssh(
                cfg,
                base,
                destination,
                args.switch_account,
                creds["switch_password"] or "",
            )
            print(
                f"  user-switch stage command result: {'OK' if ok else 'FAILED'}",
                flush=True,
            )
            expect(["privesc_via_user_switch"])

        new_incidents()
        fresh_snapshot = all_fresh_events()
        completed = True
    except (
        ValidationError,
        ConfigError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
        EOFError,
    ) as exc:
        print(f"\nStopped: {exc}", flush=True)
    except KeyboardInterrupt:
        print("\nCancelled by operator.", flush=True)
    finally:
        # Clear in-memory credentials immediately.
        creds["sudo_password"] = None
        creds["switch_password"] = None

    print("\n" + "=" * 68)
    print(" AEGIS | LIVE VALIDATION REPORT")
    print("=" * 68)
    for rule in expected:
        if rule in detected:
            sup = suppressed_info.get(rule)
            extra = f" (suppressed by {', '.join(sup)})" if sup else ""
            print(f" PASS         {RULES[rule]} [{detected[rule]}]{extra}")
        else:
            print(f" NOT VERIFIED {RULES[rule]}")

    print(f"\n{len(detected)}/{len(expected)} expected rules verified in this run.")

    if completed and len(detected) < len(expected) and cfg is not None:
        diagnostic = build_diagnostic_report(
            expected_rules=expected,
            detected=detected,
            fresh_events=fresh_snapshot,
            expected_source=source,
            expected_target=target,
            host_aliases=cfg.host_aliases,
            source_timezone=cfg.source_timezone,
            clock_check=clock_check,
        )
        print(format_diagnostic_report(diagnostic))

    if args.json_report is not None:
        payload = {
            "completed": completed,
            "expected_rules": expected,
            "detected": detected,
            "suppressed": suppressed_info,
            "diagnostic": diagnostic,
        }
        Path(args.json_report).write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        print(f"\nSaved sanitized report to: {args.json_report}")

    print("Review actual evidence in the dashboard. No log or event files were deleted.")
    return 0 if completed and len(detected) == len(expected) else 1


if __name__ == "__main__":
    raise SystemExit(main())
