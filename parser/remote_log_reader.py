"""Hardened SSH-based remote auth.log collector driven by centralized config."""

from __future__ import annotations

import shlex
import subprocess
from typing import Iterator, Optional

from config import AegisConfig, ConfigError, load_config


class SSHCollectorError(RuntimeError):
    """Raised when remote SSH log collection fails or exits unexpectedly."""


def _sanitize_error_text(raw: str, max_length: int = 240) -> str:
    single_line = " ".join((raw or "").strip().split())
    if not single_line:
        return "unknown SSH error"
    return single_line[:max_length]


def build_ssh_command(config: AegisConfig) -> list[str]:
    """Build a safe, non-shell SSH command list with host verification enabled."""
    validated = config.validate_live_ssh()

    cmd = [
        "ssh",
        "-i",
        str(validated.ssh_key_path),
        "-p",
        str(validated.ssh_port),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={validated.ssh_connect_timeout}",
    ]

    if validated.ssh_known_hosts_path is not None:
        cmd.extend(["-o", f"UserKnownHostsFile={validated.ssh_known_hosts_path}"])

    # Explicit opt-in only for isolated legacy lab targets (e.g., Metasploitable 2).
    if validated.ssh_legacy_algorithms:
        cmd.extend(
            [
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
                "-o",
                "PubkeyAcceptedAlgorithms=+ssh-rsa",
            ]
        )

    remote_cmd = f"tail -n 0 -F -- {shlex.quote(validated.remote_auth_log_path)}"
    cmd.extend(["--", f"{validated.ssh_user}@{validated.target_host}", remote_cmd])
    return cmd


def stream_logs(config: Optional[AegisConfig] = None) -> Iterator[str]:
    """Stream remote auth.log lines over SSH without shell=True."""
    effective_config = config if config is not None else load_config()
    try:
        cmd = build_ssh_command(effective_config)
    except ConfigError as exc:
        raise SSHCollectorError(f"Invalid SSH collector configuration: {exc}") from exc

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
    )

    try:
        assert process.stdout is not None
        for line in process.stdout:
            yield line.strip()
        stderr_output = process.stderr.read() if process.stderr is not None else ""
        return_code = process.wait(timeout=5)
        if return_code != 0:
            raise SSHCollectorError(
                f"SSH collector exited with status {return_code}: "
                f"{_sanitize_error_text(stderr_output)}"
            )
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()
