"""Lightweight centralized configuration for Aegis (standard library only).

Offline components (parsing, correlation, lifecycle, storage, explainability,
and deterministic narration) initialize cleanly without live laboratory settings.
Call `validate_live_config()` only before starting live collectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
from typing import Mapping, Optional

from engine.time_utils import resolve_timezone

REPO_ROOT = Path(__file__).resolve().parent
_SSH_HOST_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
_SSH_USER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")
_SAFE_REMOTE_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._/\-]+$")


class ConfigError(ValueError):
    """Raised when configuration values are invalid or incomplete for a mode."""


def _parse_bool(raw: Optional[str], default: bool, name: str) -> bool:
    if raw is None or raw.strip() == "":
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Invalid boolean for {name}: {raw!r}")


def _parse_int(
    raw: Optional[str],
    default: int,
    name: str,
    *,
    min_value: int = 1,
    max_value: Optional[int] = None,
) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid integer for {name}: {raw!r}") from exc
    if value < min_value:
        raise ConfigError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and value > max_value:
        raise ConfigError(f"{name} must be <= {max_value}, got {value}")
    return value


def _parse_aliases(raw: Optional[str]) -> dict[str, str]:
    """Parse comma-separated `alias=canonical` pairs into a normalized dict."""
    if not raw or not raw.strip():
        return {}
    aliases: dict[str, str] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        if "=" not in item:
            raise ConfigError(
                f"Invalid AEGIS_HOST_ALIASES entry {item!r}; expected alias=canonical"
            )
        alias, canonical = item.split("=", 1)
        alias_norm = alias.strip().lower()
        canonical_norm = canonical.strip().lower()
        if not alias_norm or not canonical_norm:
            raise ConfigError(
                f"Invalid AEGIS_HOST_ALIASES entry {item!r}; empty alias or canonical name"
            )
        aliases[alias_norm] = canonical_norm
    return aliases


def _resolve_optional_path(raw: Optional[str]) -> Optional[Path]:
    if raw is None or raw.strip() == "":
        return None
    return Path(raw.strip()).expanduser()


def _resolve_storage_path(raw: Optional[str], default: Path) -> Path:
    if raw is None or raw.strip() == "":
        return default
    path = Path(raw.strip()).expanduser()
    return path if path.is_absolute() else (REPO_ROOT / path).resolve()


def load_dotenv_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without external dependencies."""
    if not path.exists():
        return {}
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def validate_ssh_destination(host: str) -> str:
    """Validate an SSH target host or IP address and reject option injection."""
    cleaned = host.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ConfigError("SSH target host must be a non-empty hostname or IP address")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        if not _SSH_HOST_PATTERN.match(cleaned) or ".." in cleaned:
            raise ConfigError(f"Invalid SSH target host: {cleaned!r}")
        return cleaned


def validate_ssh_user(user: str) -> str:
    cleaned = user.strip()
    if not cleaned or not _SSH_USER_PATTERN.match(cleaned):
        raise ConfigError("Invalid SSH username")
    return cleaned


def validate_remote_log_path(remote_path: str) -> str:
    cleaned = remote_path.strip()
    if (
        not cleaned
        or ".." in cleaned.split("/")
        or not _SAFE_REMOTE_PATH_PATTERN.match(cleaned)
    ):
        raise ConfigError("Invalid remote authentication log path")
    return cleaned


@dataclass(frozen=True)
class AegisConfig:
    """Typed configuration container for Aegis runtime and offline modes."""

    # Live SSH collector settings (optional in offline mode)
    target_host: Optional[str] = None
    host_aliases: dict[str, str] = field(default_factory=dict)
    ssh_user: Optional[str] = None
    ssh_key_path: Optional[Path] = None
    ssh_port: int = 22
    ssh_connect_timeout: int = 5
    ssh_known_hosts_path: Optional[Path] = None
    ssh_legacy_algorithms: bool = False
    remote_auth_log_path: str = "/var/log/auth.log"

    # Local Suricata collector settings (optional in offline mode)
    suricata_log_path: Optional[Path] = None

    # Web/API server settings
    bind_host: str = "127.0.0.1"
    port: int = 5000

    # Engine & session settings
    engine_interval_seconds: int = 10
    session_ttl_seconds: int = 1800
    source_timezone: Optional[str] = None

    # Storage paths
    events_path: Path = field(default_factory=lambda: REPO_ROOT / "data" / "events.json")
    incidents_path: Path = field(
        default_factory=lambda: REPO_ROOT / "data" / "incidents.json"
    )

    # Optional future Ollama settings (disabled by default)
    ollama_enabled: bool = False
    ollama_url: str = "http://127.0.0.1:11434/api/generate"
    ollama_model: str = "qwen2.5:1.5b"
    ollama_timeout_seconds: int = 30

    def validate(self) -> "AegisConfig":
        """Validate mode-independent configuration constraints."""
        if not self.bind_host or not self.bind_host.strip():
            raise ConfigError("AEGIS_BIND_HOST must not be empty")
        if not (1 <= self.port <= 65535):
            raise ConfigError(f"AEGIS_PORT must be 1..65535, got {self.port}")
        if not (1 <= self.ssh_port <= 65535):
            raise ConfigError(f"AEGIS_SSH_PORT must be 1..65535, got {self.ssh_port}")
        if self.ssh_connect_timeout < 1:
            raise ConfigError("AEGIS_SSH_CONNECT_TIMEOUT must be >= 1")
        if self.engine_interval_seconds < 1:
            raise ConfigError("AEGIS_ENGINE_INTERVAL must be >= 1")
        if self.session_ttl_seconds < 1:
            raise ConfigError("AEGIS_SESSION_TTL_SECONDS must be >= 1")
        if self.source_timezone is not None:
            try:
                resolve_timezone(self.source_timezone)
            except ValueError as exc:
                raise ConfigError(f"Invalid AEGIS_SOURCE_TIMEZONE: {exc}") from exc
        if self.ollama_timeout_seconds < 1:
            raise ConfigError("AEGIS_OLLAMA_TIMEOUT_SECONDS must be >= 1")
        if self.target_host is not None:
            validate_ssh_destination(self.target_host)
        if self.ssh_user is not None:
            validate_ssh_user(self.ssh_user)
        validate_remote_log_path(self.remote_auth_log_path)
        return self

    def validate_live_ssh(self) -> "AegisConfig":
        """Validate settings required to start live SSH remote log collection."""
        self.validate()
        if not self.target_host:
            raise ConfigError("AEGIS_TARGET_HOST is required for live SSH collection")
        if not self.ssh_user:
            raise ConfigError("AEGIS_SSH_USER is required for live SSH collection")
        if not self.ssh_key_path:
            raise ConfigError("AEGIS_SSH_KEY_PATH is required for live SSH collection")
        validate_ssh_destination(self.target_host)
        validate_ssh_user(self.ssh_user)
        validate_remote_log_path(self.remote_auth_log_path)
        return self

    def validate_live_suricata(self) -> "AegisConfig":
        """Validate settings required to watch a local Suricata fast.log file."""
        self.validate()
        if not self.suricata_log_path:
            raise ConfigError(
                "AEGIS_SURICATA_LOG_PATH is required for live Suricata collection"
            )
        return self


def load_config(
    env: Optional[Mapping[str, str]] = None,
    *,
    env_file: Optional[Path] = None,
) -> AegisConfig:
    """Build and validate `AegisConfig` from environment variables (and optional .env)."""
    dotenv_values: dict[str, str] = {}
    if env is None:
        candidate = env_file if env_file is not None else (REPO_ROOT / ".env")
        dotenv_values = load_dotenv_file(candidate)
        source: Mapping[str, str] = {**dotenv_values, **os.environ}
    else:
        if env_file is not None:
            dotenv_values = load_dotenv_file(env_file)
        source = {**dotenv_values, **env}

    target_host = source.get("AEGIS_TARGET_HOST", "").strip() or None
    ssh_user = source.get("AEGIS_SSH_USER", "").strip() or None

    cfg = AegisConfig(
        target_host=target_host,
        host_aliases=_parse_aliases(source.get("AEGIS_HOST_ALIASES")),
        ssh_user=ssh_user,
        ssh_key_path=_resolve_optional_path(source.get("AEGIS_SSH_KEY_PATH")),
        ssh_port=_parse_int(
            source.get("AEGIS_SSH_PORT"), 22, "AEGIS_SSH_PORT", min_value=1, max_value=65535
        ),
        ssh_connect_timeout=_parse_int(
            source.get("AEGIS_SSH_CONNECT_TIMEOUT"),
            5,
            "AEGIS_SSH_CONNECT_TIMEOUT",
            min_value=1,
            max_value=120,
        ),
        ssh_known_hosts_path=_resolve_optional_path(source.get("AEGIS_SSH_KNOWN_HOSTS")),
        ssh_legacy_algorithms=_parse_bool(
            source.get("AEGIS_SSH_LEGACY_ALGORITHMS"),
            False,
            "AEGIS_SSH_LEGACY_ALGORITHMS",
        ),
        remote_auth_log_path=source.get(
            "AEGIS_REMOTE_AUTH_LOG_PATH", "/var/log/auth.log"
        ).strip()
        or "/var/log/auth.log",
        suricata_log_path=_resolve_optional_path(source.get("AEGIS_SURICATA_LOG_PATH")),
        bind_host=source.get("AEGIS_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=_parse_int(
            source.get("AEGIS_PORT"), 5000, "AEGIS_PORT", min_value=1, max_value=65535
        ),
        engine_interval_seconds=_parse_int(
            source.get("AEGIS_ENGINE_INTERVAL"),
            10,
            "AEGIS_ENGINE_INTERVAL",
            min_value=1,
            max_value=3600,
        ),
        session_ttl_seconds=_parse_int(
            source.get("AEGIS_SESSION_TTL_SECONDS"),
            1800,
            "AEGIS_SESSION_TTL_SECONDS",
            min_value=1,
            max_value=86400,
        ),
        source_timezone=source.get("AEGIS_SOURCE_TIMEZONE", "").strip() or None,
        events_path=_resolve_storage_path(
            source.get("AEGIS_EVENTS_PATH"), REPO_ROOT / "data" / "events.json"
        ),
        incidents_path=_resolve_storage_path(
            source.get("AEGIS_INCIDENTS_PATH"), REPO_ROOT / "data" / "incidents.json"
        ),
        ollama_enabled=_parse_bool(
            source.get("AEGIS_OLLAMA_ENABLED"), False, "AEGIS_OLLAMA_ENABLED"
        ),
        ollama_url=source.get(
            "AEGIS_OLLAMA_URL", "http://127.0.0.1:11434/api/generate"
        ).strip()
        or "http://127.0.0.1:11434/api/generate",
        ollama_model=source.get("AEGIS_OLLAMA_MODEL", "qwen2.5:1.5b").strip()
        or "qwen2.5:1.5b",
        ollama_timeout_seconds=_parse_int(
            source.get("AEGIS_OLLAMA_TIMEOUT_SECONDS"),
            30,
            "AEGIS_OLLAMA_TIMEOUT_SECONDS",
            min_value=1,
            max_value=600,
        ),
    )
    return cfg.validate()
