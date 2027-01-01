"""Automated tests for centralized configuration and mocked collector safety."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from config import AegisConfig, ConfigError, load_config
from parser.remote_log_reader import SSHCollectorError, build_ssh_command, stream_logs
from parser.suricata_log_reader import SuricataHandler


def test_config_safe_defaults_for_offline_operation():
    cfg = load_config(env={})
    assert cfg.bind_host == "127.0.0.1"
    assert cfg.port == 5000
    assert cfg.ollama_enabled is False
    assert cfg.ssh_legacy_algorithms is False
    assert cfg.target_host is None
    assert cfg.suricata_log_path is None
    # Offline init succeeds without live SSH/Suricata settings.
    with pytest.raises(ConfigError, match="AEGIS_TARGET_HOST"):
        cfg.validate_live_ssh()
    with pytest.raises(ConfigError, match="AEGIS_SURICATA_LOG_PATH"):
        cfg.validate_live_suricata()


def test_config_env_overrides_dotenv_and_aliases(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "AEGIS_PORT=8081\n"
        "AEGIS_HOST_ALIASES=192.0.2.10=lab-srv,192.0.2.11=db-srv\n"
        "AEGIS_EVENTS_PATH=custom/events.json\n",
        encoding="utf-8",
    )
    cfg = load_config(
        env={"AEGIS_PORT": "9090", "AEGIS_SESSION_TTL_SECONDS": "600"},
        env_file=env_file,
    )
    assert cfg.port == 9090
    assert cfg.session_ttl_seconds == 600
    assert cfg.host_aliases == {"192.0.2.10": "lab-srv", "192.0.2.11": "db-srv"}
    assert cfg.events_path.name == "events.json"


@pytest.mark.parametrize(
    "bad_env",
    [
        {"AEGIS_PORT": "notanint"},
        {"AEGIS_PORT": "0"},
        {"AEGIS_PORT": "70000"},
        {"AEGIS_SESSION_TTL_SECONDS": "-5"},
        {"AEGIS_ENGINE_INTERVAL": "0"},
        {"AEGIS_OLLAMA_ENABLED": "maybe"},
        {"AEGIS_HOST_ALIASES": "missing_equals"},
        {"AEGIS_TARGET_HOST": "-oProxyCommand=bad"},
        {"AEGIS_REMOTE_AUTH_LOG_PATH": "/var/log/../etc/shadow"},
    ],
)
def test_config_rejects_invalid_values(bad_env: dict[str, str]):
    with pytest.raises(ConfigError):
        load_config(env=bad_env)


def test_ssh_command_enforces_host_verification_and_opt_in_legacy(tmp_path: Path):
    key_path = tmp_path / "test_key"
    known_hosts = tmp_path / "known_hosts"

    cfg = AegisConfig(
        target_host="192.0.2.10",
        ssh_user="monitor",
        ssh_key_path=key_path,
        ssh_port=2222,
        ssh_connect_timeout=7,
        ssh_known_hosts_path=known_hosts,
    )
    cmd = build_ssh_command(cfg)
    assert "StrictHostKeyChecking=yes" in cmd
    assert "StrictHostKeyChecking=no" not in cmd
    assert "BatchMode=yes" in cmd
    assert f"UserKnownHostsFile={known_hosts}" in cmd
    assert "HostKeyAlgorithms=+ssh-rsa" not in cmd
    assert "2222" in cmd
    assert "monitor@192.0.2.10" in cmd
    assert cmd[-1] == "tail -n 0 -F -- /var/log/auth.log"
    assert "tail -n 0 -f" not in cmd[-1]

    custom_path_cfg = AegisConfig(
        target_host="192.0.2.10",
        ssh_user="monitor",
        ssh_key_path=key_path,
        remote_auth_log_path="/var/log/auth-custom.log",
    )
    custom_cmd = build_ssh_command(custom_path_cfg)
    assert custom_cmd[-1] == "tail -n 0 -F -- /var/log/auth-custom.log"
    assert "StrictHostKeyChecking=yes" in custom_cmd
    assert "BatchMode=yes" in custom_cmd

    legacy_cfg = AegisConfig(
        target_host="192.0.2.10",
        ssh_user="monitor",
        ssh_key_path=key_path,
        ssh_legacy_algorithms=True,
    )
    legacy_cmd = build_ssh_command(legacy_cfg)
    assert "StrictHostKeyChecking=yes" in legacy_cmd
    assert "BatchMode=yes" in legacy_cmd
    assert "HostKeyAlgorithms=+ssh-rsa" in legacy_cmd
    assert legacy_cmd[-1] == "tail -n 0 -F -- /var/log/auth.log"


def test_stream_logs_sanitizes_errors_and_terminates_process(tmp_path: Path):
    cfg = AegisConfig(
        target_host="192.0.2.10",
        ssh_user="monitor",
        ssh_key_path=tmp_path / "key",
    )
    fake_proc = MagicMock()
    fake_proc.stdout = io.StringIO("line one\nline two\n")
    fake_proc.stderr = io.StringIO("Permission denied (publickey).\n")
    fake_proc.wait.return_value = 255
    fake_proc.poll.return_value = 255

    with patch("parser.remote_log_reader.subprocess.Popen", return_value=fake_proc) as popen:
        gen = stream_logs(cfg)
        assert next(gen) == "line one"
        assert next(gen) == "line two"
        with pytest.raises(SSHCollectorError, match="exited with status 255"):
            next(gen)
        assert popen.call_args.kwargs["shell"] is False


def test_suricata_handler_cross_platform_and_truncation(tmp_path: Path):
    log_file = tmp_path / "fast.log"
    log_file.write_text("alert-1\n", encoding="utf-8")
    received: list[str] = []
    handler = SuricataHandler(log_file, received.append)

    fake_event = SimpleNamespace(is_directory=False, src_path=str(log_file))
    handler.on_modified(fake_event)
    assert received == ["alert-1"]

    # Simulate log truncation/rotation to smaller file.
    log_file.write_text("new\n", encoding="utf-8")
    handler.on_modified(fake_event)
    assert received == ["alert-1", "new"]
