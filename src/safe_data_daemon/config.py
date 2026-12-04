"""Configuration, OS-native paths, runtime token storage, and YAML loaders."""

from __future__ import annotations

import hmac
import json
import logging
import os
import platform
import re
import secrets
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import __version__

logger = logging.getLogger(__name__)

APP_DIR_NAME = "safe-data-daemon"
ENV_HOME_VAR = "SAFE_DATA_DAEMON_HOME"
ENV_PORT_VAR = "SAFE_DATA_DAEMON_PORT"
ENV_ALLOW_WSL_MNT_VAR = "SAFE_DATA_DAEMON_ALLOW_WSL_MNT"

LOOPBACK_HOST = "127.0.0.1"
_WSL_MNT_RE = re.compile(r"^/mnt/[a-zA-Z](/|$)")
_ENV_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DEFAULT_SENSITIVE_COLUMN_PATTERNS: list[str] = [
    r"(?i)(^|_)(phone|mobile|tel|telephone|cell)(_|$|\d)",
    r"(?i)(^|_)(id_card|id_no|idcard|ssn|passport|license)(_|$|\d)",
    r"(?i)(^|_)(bank|card_no|card_num|iban|account_no|acct)(_|$|\d)",
    r"(?i)(^|_)(email|e_mail|mail)(_|$|\d)",
    r"(?i)(^|_)(addr|address|home_addr|location)(_|$|\d)",
    r"(?i)(^|_)(salary|wage|bonus|income|amount|price|revenue|pay|cost)(_|$|\d)",
    r"(?i)(^|_)(name|real_name|full_name|customer|client|contact|person|owner)(_|$|\d)",
    r"(?i)(^|_)(company|org|corp|enterprise|vendor|supplier|merchant)(_|$|\d)",
    r"(?i)(^|_)(secret|password|passwd|pwd|token|api[_-]?key|apikey|private[_-]?key|privatekey|access[_-]?key|accesskey|secret[_-]?key|secretkey|credential)(_|$|\d)",
    r"(手机|电话|联系方式|身份证|证件号|银行卡|卡号|账号|邮箱|住址|地址|薪资|工资|奖金|金额|单价|总价|回款|姓名|客户|联系人|公司|企业|单位|密码|密钥)",
]


class WslMountPathError(ValueError):
    """Raised when Vault or daemon data directory is placed on WSL2 /mnt/<drive>."""


class ConfigValidationError(ValueError):
    """Raised when daemon configuration violates security or structural invariants."""


def is_wsl2() -> bool:
    """Detect whether the current process is running inside WSL2 Linux."""
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    if "microsoft" in platform.release().lower():
        return True
    try:
        proc_version = Path("/proc/version").read_text(encoding="utf-8", errors="ignore")
        return "microsoft" in proc_version.lower()
    except OSError:
        return False


def is_wsl_windows_mount(path: Path) -> bool:
    """Return True if a path resolves under a WSL2 Windows mount (/mnt/<drive>)."""
    raw = path.expanduser()
    candidates = [raw.as_posix()]
    try:
        candidates.append(raw.resolve(strict=False).as_posix())
    except OSError:
        pass
    return any(_WSL_MNT_RE.match(candidate) is not None for candidate in candidates)


def validate_data_dir(
    data_dir: Path,
    *,
    allow_wsl_mnt: bool = False,
    force_wsl_check: bool | None = None,
) -> Path:
    """Resolve and validate the OS-native data directory, rejecting WSL2 /mnt/<drive>."""
    resolved = data_dir.expanduser().resolve(strict=False)
    in_wsl = is_wsl2() if force_wsl_check is None else force_wsl_check
    if in_wsl and is_wsl_windows_mount(resolved):
        message = (
            f"Refusing Vault/data directory on WSL2 Windows mount '{resolved}'. "
            "Place safe-data-daemon data on native ext4 (e.g. ~/.local/share/safe-data-daemon) "
            "to prevent DuckDB lock corruption, broken 0700/0600 permissions, and 10x I/O degradation."
        )
        if allow_wsl_mnt:
            logger.warning("%s (overridden via allow_wsl_mnt=True)", message)
        else:
            raise WslMountPathError(message)
    return resolved


def resolve_default_data_dir(
    *,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> Path:
    """Resolve the OS-native user data directory for safe-data-daemon.

    - macOS: ~/Library/Application Support/safe-data-daemon
    - Windows: %LOCALAPPDATA%\\safe-data-daemon
    - Linux / WSL2: ~/.local/share/safe-data-daemon (or $XDG_DATA_HOME/safe-data-daemon)
    """
    environ = os.environ if env is None else env
    override = environ.get(ENV_HOME_VAR)
    if override and override.strip():
        return Path(override.strip()).expanduser()

    plat = sys.platform if platform_name is None else platform_name
    user_home = Path.home() if home is None else home

    if plat == "darwin":
        return user_home / "Library" / "Application Support" / APP_DIR_NAME
    if plat == "win32":
        local_app_data = environ.get("LOCALAPPDATA")
        if local_app_data and local_app_data.strip():
            return Path(local_app_data.strip()) / APP_DIR_NAME
        return user_home / "AppData" / "Local" / APP_DIR_NAME

    xdg_data_home = environ.get("XDG_DATA_HOME")
    if xdg_data_home and xdg_data_home.strip():
        return Path(xdg_data_home.strip()).expanduser() / APP_DIR_NAME
    return user_home / ".local" / "share" / APP_DIR_NAME


def _chmod_posix(path: Path, mode: int) -> None:
    """Apply POSIX file/directory mode without failing on Windows."""
    if os.name == "posix":
        os.chmod(path, mode)


def _warn_if_overpermissive(path: Path) -> None:
    """Warn on POSIX when a sensitive config file is readable by group or others."""
    if os.name != "posix" or not path.exists():
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return
    if mode & 0o077:
        logger.warning(
            "Config file '%s' has permissions %04o; expected 0600 to protect credentials.",
            path,
            mode,
        )


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ${ENV_VAR} references inside YAML strings."""
    if isinstance(value, str):
        return _ENV_PLACEHOLDER_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [_expand_env_vars(item) for item in value]
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    return value


def generate_token() -> str:
    """Generate a cryptographically secure 256-bit (64 hex chars) bearer token."""
    return secrets.token_hex(32)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(timezone.utc).isoformat()


class RuntimeInfo(BaseModel):
    """Runtime discovery metadata persisted to runtime.json (0600)."""

    model_config = ConfigDict(extra="forbid")

    pid: int = Field(..., ge=1)
    host: str = Field(default=LOOPBACK_HOST)
    port: int = Field(..., ge=1, le=65535)
    bridge_token: str = Field(..., min_length=32, repr=False)
    panel_token: str = Field(..., min_length=32, repr=False)
    started_at: str = Field(default_factory=utc_now_iso)
    version: str = Field(default=__version__)
    data_dir: str

    @field_validator("host")
    @classmethod
    def _validate_loopback(cls, value: str) -> str:
        if value != LOOPBACK_HOST:
            raise ValueError(f"Daemon must bind exclusively to {LOOPBACK_HOST}, got '{value}'")
        return value

    @model_validator(mode="after")
    def _validate_distinct_tokens(self) -> RuntimeInfo:
        if hmac.compare_digest(self.bridge_token, self.panel_token):
            raise ValueError("bridge_token and panel_token must be distinct 256-bit tokens")
        return self

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def to_public_dict(self) -> dict[str, Any]:
        """Return discovery status safe for stdout/logs (never includes tokens)."""
        return {
            "pid": self.pid,
            "host": self.host,
            "port": self.port,
            "base_url": self.base_url,
            "started_at": self.started_at,
            "version": self.version,
            "data_dir": self.data_dir,
        }


def classify_token(token: str | None, runtime_info: RuntimeInfo) -> Literal["panel", "bridge"] | None:
    """Classify a bearer token in constant time as 'panel', 'bridge', or None."""
    if not token:
        return None
    if hmac.compare_digest(token, runtime_info.panel_token):
        return "panel"
    if hmac.compare_digest(token, runtime_info.bridge_token):
        return "bridge"
    return None


def write_runtime_info(path: Path, info: RuntimeInfo) -> None:
    """Atomically write runtime.json with strict 0600 permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_posix(path.parent, 0o700)

    payload = json.dumps(info.model_dump(mode="json"), indent=2, sort_keys=True).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(prefix=".runtime-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _chmod_posix(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_runtime_info(path: Path) -> RuntimeInfo | None:
    """Read and validate runtime.json, returning None if absent or unreadable."""
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return RuntimeInfo.model_validate(raw)
    except (OSError, ValueError, TypeError) as exc:
        logger.debug("Ignoring unreadable runtime.json at '%s': %s", path, exc)
        return None


def remove_runtime_info(
    path: Path,
    *,
    expected_pid: int | None = None,
    expected_panel_token: str | None = None,
) -> bool:
    """Remove runtime.json if present (optionally guarding against removing another owner's file)."""
    if not path.exists():
        return False
    if expected_pid is not None or expected_panel_token is not None:
        current = read_runtime_info(path)
        if current is not None:
            if expected_pid is not None and current.pid != expected_pid:
                return False
            if expected_panel_token is not None and not hmac.compare_digest(
                current.panel_token, expected_panel_token
            ):
                return False
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# YAML Configuration Models
# ---------------------------------------------------------------------------


class DatabaseConnectionConfig(BaseModel):
    """Single database connection entry with separate read-only and write credentials."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    dialect: Literal["mysql", "postgresql", "sqlite"]
    read_dsn: str = Field(..., min_length=1, repr=False)
    write_dsn: str | None = Field(default=None, repr=False)
    max_rows_browse: int = Field(default=1000, ge=1, le=50_000)
    query_timeout_seconds: int = Field(default=30, ge=1, le=300)
    ssl: bool | str | None = None

    @field_validator("dialect", mode="before")
    @classmethod
    def _normalize_dialect(cls, value: Any) -> Any:
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"pg", "postgres", "postgresql"}:
                return "postgresql"
            return lowered
        return value

    def to_safe_summary(self) -> dict[str, Any]:
        """Return connection metadata without exposing DSNs or passwords."""
        return {
            "name": self.name,
            "dialect": self.dialect,
            "has_write_account": self.write_dsn is not None,
            "max_rows_browse": self.max_rows_browse,
            "query_timeout_seconds": self.query_timeout_seconds,
        }


class ConnectionsConfig(BaseModel):
    """Schema for config/connections.local.yaml."""

    model_config = ConfigDict(extra="forbid")

    connections: dict[str, DatabaseConnectionConfig] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _normalize_connections_shape(cls, data: Any) -> Any:
        if data is None:
            return {"connections": {}}
        if not isinstance(data, dict):
            raise ValueError("connections.local.yaml must contain a YAML mapping")
        raw = data.get("connections", {})
        normalized: dict[str, Any] = {}
        if isinstance(raw, list):
            for entry in raw:
                if not isinstance(entry, dict) or "name" not in entry:
                    raise ValueError("Each connection list item must be a mapping with 'name'")
                item = dict(entry)
                if "dsn" in item and "read_dsn" not in item:
                    item["read_dsn"] = item.pop("dsn")
                normalized[str(item["name"])] = item
        elif isinstance(raw, dict):
            for name, entry in raw.items():
                if isinstance(entry, DatabaseConnectionConfig):
                    item = entry.model_dump()
                elif isinstance(entry, dict):
                    item = dict(entry)
                else:
                    raise ValueError(f"Connection '{name}' must be a YAML mapping")
                item.setdefault("name", str(name))
                if "dsn" in item and "read_dsn" not in item:
                    item["read_dsn"] = item.pop("dsn")
                normalized[str(name)] = item
        else:
            raise ValueError("'connections' must be a mapping or list")
        return {"connections": normalized}

    def get_connection(self, name: str) -> DatabaseConnectionConfig | None:
        return self.connections.get(name)


class TableMaskingRule(BaseModel):
    """Per-table column masking overrides."""

    model_config = ConfigDict(extra="forbid")

    masked_columns: list[str] = Field(default_factory=list)
    allowed_columns: list[str] = Field(default_factory=list)
    column_kinds: dict[str, str] = Field(default_factory=dict)


class CustomTermRule(BaseModel):
    """Custom dictionary term for dataset/global masking."""

    model_config = ConfigDict(extra="forbid")

    term: str = Field(..., min_length=2)
    kind: str = Field(default="ORG")
    aliases: list[str] = Field(default_factory=list)

    @field_validator("kind")
    @classmethod
    def _normalize_kind(cls, value: str) -> str:
        return value.strip().upper()


class XlsxLimitsConfig(BaseModel):
    """Bounded .xlsx upload and parsing safety limits."""

    model_config = ConfigDict(extra="forbid")

    max_file_size_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    max_uncompressed_bytes: int = Field(default=250 * 1024 * 1024, ge=1024)
    max_zip_inflation_ratio: float = Field(default=50.0, ge=1.0)
    max_rows: int = Field(default=100_000, ge=1)
    max_cols: int = Field(default=200, ge=1)
    max_cells: int = Field(default=2_000_000, ge=1)
    max_cell_chars: int = Field(default=32_768, ge=16)


class MaskingRulesConfig(BaseModel):
    """Schema for config/masking-rules.yaml."""

    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(default="v1", min_length=1)
    default_tier: Literal["L1", "L2"] = Field(default="L1")
    sdc_min_cell_size: int = Field(default=5, ge=5)
    sensitive_column_patterns: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SENSITIVE_COLUMN_PATTERNS)
    )
    table_rules: dict[str, TableMaskingRule] = Field(default_factory=dict)
    custom_terms: list[CustomTermRule] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)
    guard_model_version: str = Field(default="v0.1.3")
    guard_min_score: float = Field(default=0.8, ge=0.0, le=1.0)
    guard_floor_score: float = Field(default=0.5, ge=0.0, le=1.0)
    guard_idle_unload_seconds: int = Field(default=300, ge=10)
    l1_max_remark_samples: Literal[0] = Field(default=0)
    l2_max_remark_samples: int = Field(default=5, ge=0, le=5)
    db_query_masked_max_rows: int = Field(default=30, ge=1, le=30)
    xlsx_limits: XlsxLimitsConfig = Field(default_factory=XlsxLimitsConfig)
    vault_lru_capacity: int = Field(default=200_000, ge=1_000)
    vault_session_ttl_seconds: int = Field(default=86_400, ge=60)


class QllmBackendConfig(BaseModel):
    """Single tool-less OpenAI-compatible Q-LLM backend for L2 extraction."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    base_url: str = Field(..., min_length=1)
    model: str = Field(..., min_length=1)
    api_key: str | None = Field(default=None, repr=False)
    api_key_env: str | None = Field(default=None)
    timeout_seconds: float = Field(default=60.0, ge=1.0, le=300.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    batch_size: int = Field(default=20, ge=1, le=20)
    max_concurrency: int = Field(default=4, ge=1, le=16)
    use_system_proxy: bool = Field(default=True)

    @field_validator("base_url")
    @classmethod
    def _validate_http_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("Q-LLM base_url must start with http:// or https://")
        return cleaned

    def resolve_api_key(self) -> str | None:
        if self.api_key:
            return self.api_key
        if self.api_key_env:
            return os.environ.get(self.api_key_env) or None
        return None

    def to_safe_summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "base_url": self.base_url,
            "model": self.model,
            "batch_size": self.batch_size,
            "max_concurrency": self.max_concurrency,
            "timeout_seconds": self.timeout_seconds,
            "has_api_key": self.resolve_api_key() is not None,
        }


class QllmBackendsConfig(BaseModel):
    """Schema for config/qllm-backends.yaml (L2 OpenAI-compatible Q-LLM only; no L3 Ollama)."""

    model_config = ConfigDict(extra="forbid")

    default_backend: str | None = None
    backends: dict[str, QllmBackendConfig] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _normalize_backends_shape(cls, data: Any) -> Any:
        if data is None:
            return {"default_backend": None, "backends": {}}
        if not isinstance(data, dict):
            raise ValueError("qllm-backends.yaml must contain a YAML mapping")
        if "ollama" in data or data.get("tier") == "L3":
            raise ValueError("Local L3/Ollama backends are not supported; use OpenAI-compatible L2 Q-LLM")
        raw = data.get("backends", {})
        normalized: dict[str, Any] = {}
        if isinstance(raw, list):
            for entry in raw:
                if not isinstance(entry, dict) or "name" not in entry:
                    raise ValueError("Each backend list item must be a mapping with 'name'")
                normalized[str(entry["name"])] = dict(entry)
        elif isinstance(raw, dict):
            for name, entry in raw.items():
                if isinstance(entry, QllmBackendConfig):
                    item = entry.model_dump()
                elif isinstance(entry, dict):
                    item = dict(entry)
                else:
                    raise ValueError(f"Q-LLM backend '{name}' must be a YAML mapping")
                item.setdefault("name", str(name))
                normalized[str(name)] = item
        else:
            raise ValueError("'backends' must be a mapping or list")
        return {
            "default_backend": data.get("default_backend"),
            "backends": normalized,
        }

    @model_validator(mode="after")
    def _validate_default_backend(self) -> QllmBackendsConfig:
        if self.default_backend and self.default_backend not in self.backends:
            raise ValueError(f"default_backend '{self.default_backend}' is not defined in backends")
        return self

    def get_backend(self, name: str | None = None) -> QllmBackendConfig | None:
        key = name or self.default_backend
        if key:
            return self.backends.get(key)
        if len(self.backends) == 1:
            return next(iter(self.backends.values()))
        return None


def _load_yaml_file(path: Path, *, expand_env: bool = True) -> Any:
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return None
    loaded = yaml.safe_load(text)
    if expand_env:
        return _expand_env_vars(loaded)
    return loaded


def load_connections_config(path: Path) -> ConnectionsConfig:
    """Load config/connections.local.yaml (warning if permissions are too open)."""
    _warn_if_overpermissive(path)
    raw = _load_yaml_file(path, expand_env=True)
    return ConnectionsConfig.model_validate(raw)


def load_masking_rules_config(path: Path) -> MaskingRulesConfig:
    """Load config/masking-rules.yaml, falling back to safe L1 defaults if absent."""
    raw = _load_yaml_file(path, expand_env=False)
    if raw is None:
        return MaskingRulesConfig()
    return MaskingRulesConfig.model_validate(raw)


def load_qllm_backends_config(path: Path) -> QllmBackendsConfig:
    """Load config/qllm-backends.yaml (OpenAI-compatible L2 Q-LLM endpoints)."""
    _warn_if_overpermissive(path)
    raw = _load_yaml_file(path, expand_env=True)
    return QllmBackendsConfig.model_validate(raw)


class DaemonConfig(BaseModel):
    """Complete resolved configuration and directory layout for safe-data-daemon."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    data_dir: Path
    host: str = Field(default=LOOPBACK_HOST)
    port: int = Field(default=0, ge=0, le=65535)
    allow_wsl_mnt: bool = False
    connections: ConnectionsConfig = Field(default_factory=ConnectionsConfig)
    masking_rules: MaskingRulesConfig = Field(default_factory=MaskingRulesConfig)
    qllm_backends: QllmBackendsConfig = Field(default_factory=QllmBackendsConfig)

    @field_validator("host")
    @classmethod
    def _enforce_loopback_host(cls, value: str) -> str:
        if value != LOOPBACK_HOST:
            raise ConfigValidationError(
                f"safe-data-daemon binds exclusively to {LOOPBACK_HOST}, got '{value}'"
            )
        return value

    @property
    def config_dir(self) -> Path:
        return self.data_dir / "config"

    @property
    def models_dir(self) -> Path:
        return self.data_dir / "models"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"

    @property
    def vault_incoming_dir(self) -> Path:
        return self.vault_dir / "incoming"

    @property
    def vault_staging_dir(self) -> Path:
        return self.vault_dir / "staging"

    @property
    def vault_exports_dir(self) -> Path:
        return self.vault_dir / "exports"

    @property
    def vault_cache_dir(self) -> Path:
        return self.vault_dir / "cache"

    @property
    def audit_db_path(self) -> Path:
        return self.data_dir / "audit.sqlite3"

    @property
    def runtime_file(self) -> Path:
        return self.data_dir / "runtime.json"

    @property
    def lock_file(self) -> Path:
        return self.data_dir / "daemon.lock"

    @property
    def connections_config_path(self) -> Path:
        return self.config_dir / "connections.local.yaml"

    @property
    def masking_rules_config_path(self) -> Path:
        return self.config_dir / "masking-rules.yaml"

    @property
    def qllm_backends_config_path(self) -> Path:
        return self.config_dir / "qllm-backends.yaml"

    def ensure_directories(self) -> None:
        """Create data, config, models, and Vault directories with 0700 permissions on POSIX."""
        dirs = [
            self.data_dir,
            self.config_dir,
            self.models_dir,
            self.vault_dir,
            self.vault_incoming_dir,
            self.vault_staging_dir,
            self.vault_exports_dir,
            self.vault_cache_dir,
        ]
        for directory in dirs:
            directory.mkdir(parents=True, exist_ok=True)
            _chmod_posix(directory, 0o700)

    def reload_yaml_configs(self) -> None:
        """Reload connections, masking-rules, and qllm-backends YAML files from config_dir."""
        self.connections = load_connections_config(self.connections_config_path)
        self.masking_rules = load_masking_rules_config(self.masking_rules_config_path)
        self.qllm_backends = load_qllm_backends_config(self.qllm_backends_config_path)


def load_config(
    *,
    data_dir: Path | str | None = None,
    port: int | None = None,
    allow_wsl_mnt: bool | None = None,
    ensure_dirs: bool = True,
    force_wsl_check: bool | None = None,
) -> DaemonConfig:
    """Resolve OS-native paths, validate WSL2 safety, create Vault dirs, and load YAML configs."""
    raw_dir = Path(data_dir) if data_dir is not None else resolve_default_data_dir()
    allow_mnt = (
        os.environ.get(ENV_ALLOW_WSL_MNT_VAR, "").strip().lower() in {"1", "true", "yes"}
        if allow_wsl_mnt is None
        else allow_wsl_mnt
    )
    validated_dir = validate_data_dir(
        raw_dir,
        allow_wsl_mnt=allow_mnt,
        force_wsl_check=force_wsl_check,
    )

    resolved_port = port
    if resolved_port is None:
        env_port = os.environ.get(ENV_PORT_VAR, "").strip()
        if env_port:
            try:
                resolved_port = int(env_port)
            except ValueError as exc:
                raise ConfigValidationError(
                    f"Invalid {ENV_PORT_VAR} value '{env_port}'"
                ) from exc
        else:
            resolved_port = 0

    cfg = DaemonConfig(
        data_dir=validated_dir,
        host=LOOPBACK_HOST,
        port=resolved_port,
        allow_wsl_mnt=allow_mnt,
    )
    if ensure_dirs:
        cfg.ensure_directories()
    cfg.reload_yaml_configs()
    return cfg
