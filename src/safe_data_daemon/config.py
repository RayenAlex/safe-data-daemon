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
import urllib.parse
from collections.abc import Callable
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
# A password typed in the panel may name a variable of this namespace and nothing else. Any other ${ENV_VAR}
# in a form field is taken literally, so a form can never make the daemon read the rest of the host's environment.
PANEL_SECRET_ENV_PREFIX = "SAFE_DATA_DB_"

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


class ConnectionDsnExpansionError(ConfigValidationError):
    """A ${ENV_VAR} of a DSN whose value cannot be put where the DSN has it without changing what the DSN says."""


_URL_DSN_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
# A host and port as a URL spells them. No driver here reads percent-encoding back out of them, so an environment
# variable may only supply plain text there.
_HOST_OR_PORT_RE = re.compile(r"(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])?(?::[0-9]{1,5})?")
# The database in the path of a MySQL URL, which pymysql reads as written.
_DATABASE_NAME_RE = re.compile(r"[\w.$-]+")
# One unquoted value of a PostgreSQL keyword string, as libpq ends it.
_BARE_KEYWORD_VALUE_RE = re.compile(r"[^ \t\n\v\f\r'\\=]*")
_KEYWORD_SEPARATORS = " \t\n\v\f\r"
_DSN_KEYS = ("read_dsn", "write_dsn")


def _dsn_refused(variable: str | None, what: str) -> ConnectionDsnExpansionError:
    # The variable's name, never its value: it is a password as often as not.
    which = f"{variable} " if variable else ""
    return ConnectionDsnExpansionError(
        f"the environment variable {which}in a connection DSN {what}; "
        "rewrite the DSN so that it does not need one there"
    )


# How a value goes into one place of a DSN: (variable, value) -> text.
_Place = Callable[[str, str], str]


def _percent_encode(variable: str, value: str) -> str:
    # surrogateescape hands back the bytes a non-UTF-8 environment variable was read from, so that the driver
    # receives them exactly as before instead of failing to encode the DSN.
    return urllib.parse.quote(value.encode("utf-8", "surrogateescape"), safe="")


def _escape_quoted_keyword_value(variable: str, value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _plain_text(pattern: re.Pattern[str], what: str) -> _Place:
    def place(variable: str, value: str) -> str:
        if not pattern.fullmatch(value):
            raise _dsn_refused("${" + variable + "}", what)
        return value

    return place


def _expand_in(text: str, place: _Place) -> str:
    """`text` with each of its ${ENV_VAR} replaced by the variable's value as `place` writes it."""
    runs = _ENV_PLACEHOLDER_RE.split(text)  # the odd runs are the variable names
    return "".join(
        run if index % 2 == 0 else place(run, os.environ.get(run, "")) for index, run in enumerate(runs)
    )


def _cut(text: str, at: str) -> tuple[str, str, str]:
    """`text` up to its first character of `at`, that character, and the rest (the character is "" at the end)."""
    positions = [index for char in at if (index := text.find(char)) >= 0]
    if not positions:
        return text, "", ""
    index = min(positions)
    return text[:index], text[index], text[index + 1 :]


def _expand_query(query: str) -> str:
    """A URL query with its values' ${ENV_VAR} percent-encoded: every driver that reads a query decodes them."""
    pieces = []
    for piece in query.split("&"):
        key, equals, value = piece.partition("=")
        if placeholder := _ENV_PLACEHOLDER_RE.search(key):
            raise _dsn_refused(placeholder.group(0), "may not name a URL parameter")
        pieces.append(key + equals + _expand_in(value, _percent_encode))
    return "&".join(pieces)


def _expand_url_dsn(dialect: str, raw: str) -> str:
    prefix = _URL_DSN_RE.match(raw)
    authority, separator, tail = _cut(raw[prefix.end() :], "/?" if dialect == "postgresql" else "/?#")
    tail = separator + tail
    account, at_sign, host_port = "", "", authority
    if "@" in authority:
        if placeholder := (_ENV_PLACEHOLDER_RE.search(authority) if authority.count("@") > 1 else None):
            # libpq ends the account at the first '@', Python's urlparse at the last one.
            raise _dsn_refused(placeholder.group(0), "in the account of a URL that holds more than one '@' cannot be placed")
        account, host_port = authority.rsplit("@", 1)
        at_sign = "@"
    user, colon, password = account.partition(":")
    account = _expand_in(user, _percent_encode) + colon + _expand_in(password, _percent_encode)
    host_port = _expand_in(host_port, _plain_text(_HOST_OR_PORT_RE, "may only supply a hostname, an address, or a port"))
    path, question, rest = _cut(tail, "?" if dialect == "postgresql" else "?#")
    query, hash_sign, fragment = rest, "", ""
    if dialect == "postgresql":
        # libpq reads no fragment: there a '#' goes on being part of the path or of the query.
        path = _expand_in(path, _percent_encode)
    else:
        path = _expand_in(path, _plain_text(_DATABASE_NAME_RE, "may only supply a plain database name"))
        # Python's urlparse ends the query at a '#'.
        if question == "#":  # no query: the fragment follows the path directly
            question, query, hash_sign, fragment = "", "", "#", rest
        else:
            query, hash_sign, fragment = _cut(rest, "#")
        fragment = _expand_in(fragment, _percent_encode)
    return (
        raw[: prefix.end()]
        + account
        + at_sign
        + host_port
        + path
        + question
        + (_expand_query(query) if question else query)
        + hash_sign
        + fragment
    )


def _expand_conninfo_dsn(raw: str) -> str:
    """A PostgreSQL keyword string, each ${ENV_VAR} escaped for the value libpq reads it in."""
    out: list[str] = []
    index, end = 0, len(raw)
    while index < end:
        if raw[index] in _KEYWORD_SEPARATORS:
            out.append(raw[index])
            index += 1
            continue
        # The parameter name ends at whitespace or '='; libpq allows whitespace around the '='.
        stop = index
        while stop < end and raw[stop] != "=" and raw[stop] not in _KEYWORD_SEPARATORS:
            if raw.startswith("\\", stop):
                stop += 2
                continue
            if placeholder := _ENV_PLACEHOLDER_RE.match(raw, stop):
                raise _dsn_refused(placeholder.group(0), "may not name a connection parameter")
            stop += 1
        out.append(raw[index:stop])
        index = stop
        while index < end and raw[index] in _KEYWORD_SEPARATORS:
            out.append(raw[index])
            index += 1
        if index >= end:
            break
        if raw[index] == "=":
            out.append("=")
            index += 1
            while index < end and raw[index] in _KEYWORD_SEPARATORS:
                out.append(raw[index])
                index += 1
        if index >= end:
            break
        if raw[index] == "'":
            closing = index + 1
            while closing < end:
                if raw.startswith("\\", closing):
                    closing += 2
                    continue
                if raw[closing] == "'":
                    break
                closing += 1
            out.append("'" + _expand_in(raw[index + 1 : closing], _escape_quoted_keyword_value))
            index = min(closing + 1, end)
            if closing < end:
                out.append("'")
        else:
            stop = index
            while stop < end and raw[stop] not in _KEYWORD_SEPARATORS:
                stop += 1
            out.append(
                _expand_in(
                    raw[index:stop],
                    _plain_text(_BARE_KEYWORD_VALUE_RE, "in an unquoted connection parameter may only supply a single word"),
                )
            )
            index = stop
    return "".join(out)


def _expand_file_uri(raw: str) -> str:
    """A sqlite `file:` URI, whose path and query values SQLite reads percent-decoded."""
    path, question, query = _cut(raw[len("file:") :], "?")
    return "file:" + _expand_in(path, _percent_encode) + question + (_expand_query(query) if question else "")


def _assert_libpq_reads_the_same_target(template: str, expanded: str) -> None:
    """libpq must read `expanded` as `template`, except for the parameters that held a ${ENV_VAR}.

    The encoding above already keeps every value inside its own parameter. This asks libpq itself, so that a
    mistake in it refuses the DSN instead of sending a connection elsewhere.
    """
    from psycopg.conninfo import conninfo_to_dict

    try:
        before, after = conninfo_to_dict(template), conninfo_to_dict(expanded)
    except Exception:
        # Not libpq's to read, before or after: the connection attempt reports that.
        return
    for key, value in before.items():
        if not _ENV_PLACEHOLDER_RE.search(value) and after.get(key) != value:
            raise _dsn_refused(None, f"would change the connection parameter '{key}', which it is not written in")
    if set(after) - set(before):
        raise _dsn_refused(None, "would add a connection parameter")


def expand_dsn_env_vars(dialect: str, raw: str) -> str:
    """`raw` with its ${ENV_VAR} expanded, each value put as the driver reads that part of the DSN.

    A value is text, never syntax: percent-encoded where the driver decodes it (a URL's user, password, path,
    and query values), escaped inside a quoted keyword value. Where the driver would read it as written (a
    host, a port, a MySQL database, an unquoted keyword value) it has to be plain, or the DSN is refused: a
    password holding '@', '/', ':' or '?' must neither send the connection to another host nor turn up as
    part of one. A variable that is not set expands to "".
    """
    if not _ENV_PLACEHOLDER_RE.search(raw):
        return raw
    candidate = raw.strip()
    if dialect == "sqlite":
        return _expand_file_uri(candidate) if candidate.startswith("file:") else _expand_env_vars(raw)  # opened as a plain path
    if _URL_DSN_RE.match(candidate):
        expanded = _expand_url_dsn(dialect, candidate)
        if dialect == "postgresql":
            _assert_libpq_reads_the_same_target(candidate, expanded)
        return expanded
    if dialect == "postgresql":
        expanded = _expand_conninfo_dsn(raw)
        _assert_libpq_reads_the_same_target(raw, expanded)
        return expanded
    raise _dsn_refused(None, f"is not a recognized {dialect} URL DSN")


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


def _atomic_write_private(path: Path, payload: bytes, *, tmp_prefix: str) -> None:
    """Atomically replace a credential file: same-directory temp file, 0600, fsync, then os.replace.

    Readers only ever see the previous or the next complete file, and no other user can read the
    temp file that briefly holds the secrets.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_posix(path.parent, 0o700)

    fd, tmp_name = tempfile.mkstemp(prefix=tmp_prefix, suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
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


def write_runtime_info(path: Path, info: RuntimeInfo) -> None:
    """Atomically write runtime.json with strict 0600 permissions on POSIX."""
    payload = json.dumps(info.model_dump(mode="json"), indent=2, sort_keys=True).encode("utf-8")
    _atomic_write_private(path, payload, tmp_prefix=".runtime-")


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


CONNECTION_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


def _unset_if_blank(value: Any) -> Any:
    return value.strip() or None if isinstance(value, str) else value


def _unset_if_empty(value: Any) -> Any:
    # Unlike a text field, a secret keeps its surrounding whitespace.
    return value or None if isinstance(value, str) else value


class ConnectionFormRequest(BaseModel):
    """Shared form fields of the panel's connection requests; blank means "not provided"."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    host: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    database: str | None = Field(default=None, max_length=255)
    user: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, max_length=4096, repr=False)
    sqlite_path: str | None = Field(default=None, alias="sqlitePath", max_length=4096)

    @field_validator("host", "database", "user", "sqlite_path", mode="before")
    @classmethod
    def _blank_text_is_unset(cls, value: Any) -> Any:
        return _unset_if_blank(value)

    @field_validator("password", mode="before")
    @classmethod
    def _empty_secret_is_unset(cls, value: Any) -> Any:
        return _unset_if_empty(value)


class ConnectionUpsertRequest(ConnectionFormRequest):
    """POST /connections body. Passwords are write-only: they are stored, never echoed back."""

    name: str = Field(min_length=1, max_length=64, pattern=CONNECTION_NAME_PATTERN)
    previous_name: str | None = Field(default=None, alias="previousName", min_length=1, max_length=256)
    dialect: Literal["mysql", "postgresql", "sqlite"]
    write_user: str | None = Field(default=None, alias="writeUser", max_length=128)
    write_password: str | None = Field(default=None, alias="writePassword", max_length=4096, repr=False)
    clear_write_credential: bool = Field(default=False, alias="clearWriteCredential")
    max_rows_browse: int | None = Field(default=None, alias="maxRowsBrowse", ge=1, le=50_000)
    query_timeout_seconds: int | None = Field(default=None, alias="queryTimeoutSeconds", ge=1, le=300)

    @field_validator("previous_name", "write_user", mode="before")
    @classmethod
    def _blank_extra_text_is_unset(cls, value: Any) -> Any:
        return _unset_if_blank(value)

    @field_validator("write_password", mode="before")
    @classmethod
    def _empty_write_secret_is_unset(cls, value: Any) -> Any:
        return _unset_if_empty(value)


class ConnectionTestRequest(ConnectionFormRequest):
    """POST /connections/test body: a saved connection by name, or an unsaved form draft."""

    existing_name: str | None = Field(default=None, alias="existingName", min_length=1, max_length=256)
    dialect: Literal["mysql", "postgresql", "sqlite"] | None = None

    @field_validator("existing_name", mode="before")
    @classmethod
    def _blank_existing_name_is_unset(cls, value: Any) -> Any:
        return _unset_if_blank(value)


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


def expand_connections_env(connections: ConnectionsConfig) -> ConnectionsConfig:
    """These connections as the daemon loads them: ${ENV_VAR} expanded, a DSN the way its driver reads it."""
    document = _expand_env_vars(
        {
            "connections": {
                name: {key: value for key, value in entry.model_dump(mode="json").items() if key not in _DSN_KEYS}
                for name, entry in connections.connections.items()
            }
        }
    )
    for name, expanded in document["connections"].items():
        stored = connections.connections[name]
        for key in _DSN_KEYS:
            if getattr(stored, key):
                try:
                    expanded[key] = expand_dsn_env_vars(stored.dialect, getattr(stored, key))
                except ConnectionDsnExpansionError as exc:
                    raise ConnectionDsnExpansionError(f"connection '{name}', {key}: {exc}") from None
    return ConnectionsConfig.model_validate(document)


def load_connections_config(path: Path, *, expand_env: bool = True) -> ConnectionsConfig:
    """Load config/connections.local.yaml (warning if permissions are too open).

    expand_env=False returns the file as written, so a read-modify-write cycle can keep
    ${ENV_VAR} placeholders instead of baking the expanded secret back into the file.
    """
    _warn_if_overpermissive(path)
    connections = ConnectionsConfig.model_validate(_load_yaml_file(path, expand_env=False))
    return expand_connections_env(connections) if expand_env else connections


def write_connections_config(path: Path, connections: ConnectionsConfig) -> None:
    """Atomically write config/connections.local.yaml with strict 0600 permissions on POSIX."""
    document = {
        "connections": {
            name: entry.model_dump(mode="json", exclude_none=True) for name, entry in connections.connections.items()
        }
    }
    # width keeps every credential on one line; allow_unicode stores non-ASCII secrets and paths readable.
    body = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)
    payload = ("# safe-data-daemon connections. May hold credentials: keep this file private.\n" + body).encode("utf-8")
    _atomic_write_private(path, payload, tmp_prefix=".connections-")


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
