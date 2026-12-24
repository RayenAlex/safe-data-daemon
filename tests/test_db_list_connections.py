"""Tests for the bridge-restricted connection discovery tool db_list_connections and the connection error split."""

from __future__ import annotations

import io
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import openpyxl
import pytest
from fastapi.testclient import TestClient

from safe_data_daemon.bridge_mcp import (
    _SAFE_MCP_ERROR_TEMPLATES,
    CANONICAL_TOOL_NAMES,
    BridgeHttpError,
    _format_safe_mcp_error,
    build_tool_definitions,
    sanitize_tool_result,
)
from safe_data_daemon.config import (
    ConnectionsConfig,
    DatabaseConnectionConfig,
    RuntimeInfo,
    generate_token,
    load_config,
)
from safe_data_daemon.daemon import create_app
from safe_data_daemon.db_service import (
    ConnectionNotFoundError,
    DbService,
    NoConnectionsConfiguredError,
)
from safe_data_daemon.state import init_state, reset_state

LIST_CONNECTIONS_URL = "/bridge/tools/db_list_connections"

# Planted into the connection config; none of it may ever reach a bridge caller.
_DB_USER = "ledger_admin"
_DB_PASSWORD = "Sup3r-Secret-Pa55w0rd"
_DB_HOST = "10.23.45.67"
_SQLITE_FILE_NAME = "secret-crm.sqlite3"

_FORBIDDEN_KEY_NAMES = (
    "host",
    "port",
    "user",
    "password",
    "dsn",
    "read_dsn",
    "write_dsn",
    "configPath",
    "url",
    "filePath",
)


def _rich_connections(tmp_path: Path) -> dict[str, DatabaseConnectionConfig]:
    """Connections whose DSNs carry a host, a user, a password, and an on-disk path."""
    return {
        "ledger_mysql": DatabaseConnectionConfig(
            name="ledger_mysql",
            dialect="mysql",
            read_dsn=f"mysql://{_DB_USER}:{_DB_PASSWORD}@{_DB_HOST}:3306/ledger",
            write_dsn=f"mysql://{_DB_USER}:{_DB_PASSWORD}@{_DB_HOST}:3306/ledger",
        ),
        "analytics_pg": DatabaseConnectionConfig(
            name="analytics_pg",
            dialect="postgresql",
            read_dsn=f"postgresql://{_DB_USER}:{_DB_PASSWORD}@{_DB_HOST}:5432/analytics",
        ),
        "crm_sqlite": DatabaseConnectionConfig(
            name="crm_sqlite",
            dialect="sqlite",
            read_dsn=str(tmp_path / _SQLITE_FILE_NAME),
        ),
    }


def _make_leads_xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Leads"
    ws.append(["company", "amount"])
    ws.append(["Acme", 120.5])
    ws.append(["Globex", 64.0])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.fixture()
def make_daemon(tmp_path: Path) -> Iterator[Callable[..., dict[str, Any]]]:
    """Build a TestClient app bound to its own state, so each test picks its own connection set."""
    built = 0

    def _make(connections: dict[str, DatabaseConnectionConfig] | None = None) -> dict[str, Any]:
        nonlocal built
        data_dir = tmp_path / f"daemon-{built}"
        built += 1
        cfg = load_config(data_dir=data_dir)
        cfg.connections = ConnectionsConfig(connections=connections or {})
        panel_tok = generate_token()
        bridge_tok = generate_token()
        state = init_state(
            cfg,
            runtime_info=RuntimeInfo(
                host="127.0.0.1",
                port=19878,
                pid=12345,
                panel_token=panel_tok,
                bridge_token=bridge_tok,
                data_dir=str(data_dir),
            ),
        )
        return {
            "data_dir": data_dir,
            "client": TestClient(create_app(state)),
            "panel_headers": {"Authorization": f"Bearer {panel_tok}"},
            "bridge_headers": {"Authorization": f"Bearer {bridge_tok}"},
        }

    yield _make
    reset_state()


def _safe_mcp_error(resp: Any) -> tuple[str, str]:
    """Decode a daemon error the way DaemonBridgeClient.call_tool does, then apply the bridge templates."""
    detail = resp.json()["detail"]
    return _format_safe_mcp_error(
        BridgeHttpError(resp.status_code, str(detail.get("message") or detail), code=str(detail.get("code")))
    )


def _assert_nothing_local_leaked(raw: str, data_dir: Path) -> None:
    lowered = raw.lower()
    for secret in (
        _DB_USER.lower(),
        _DB_PASSWORD.lower(),
        _DB_HOST,
        "3306",
        "5432",
        "mysql://",
        "postgresql://",
        _SQLITE_FILE_NAME,
        "connections.local.yaml",
        str(data_dir).lower(),
    ):
        assert secret not in lowered, secret
    for key in _FORBIDDEN_KEY_NAMES:
        assert f'"{key}"' not in raw, key


def test_db_list_connections_is_a_canonical_parameterless_tool() -> None:
    tools = {tool.name: tool for tool in build_tool_definitions()}
    assert set(tools) == set(CANONICAL_TOOL_NAMES)
    assert len(tools) == len(CANONICAL_TOOL_NAMES)

    discovery = tools["db_list_connections"]
    assert discovery.input_schema == {
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    }

    for tool_name in ("db_schema", "db_query_masked", "db_browse", "db_export_xlsx"):
        assert tool_name in discovery.description
        assert "db_list_connections" in tools[tool_name].input_schema["properties"]["connection"]["description"]
    assert "db_list_connections" in tools["xlsx_run_pipeline"].input_schema["properties"]["target_connection"]["description"]


def test_bridge_lists_only_alias_dialect_and_capability_flags(make_daemon: Callable[..., dict[str, Any]], tmp_path: Path) -> None:
    env = make_daemon(_rich_connections(tmp_path))

    resp = env["client"].post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={})

    assert resp.status_code == 200
    # crm_sqlite has no write DSN: its file alone is not a write credential.
    assert resp.json() == {
        "connections": [
            {"name": "ledger_mysql", "dialect": "mysql", "readOnly": True, "hasWriteCredential": True},
            {"name": "analytics_pg", "dialect": "postgresql", "readOnly": True, "hasWriteCredential": False},
            {"name": "crm_sqlite", "dialect": "sqlite", "readOnly": True, "hasWriteCredential": False},
        ],
        "count": 3,
    }
    _assert_nothing_local_leaked(resp.text, env["data_dir"])


def test_bridge_returns_an_empty_list_when_nothing_is_configured(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()

    resp = env["client"].post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={})

    assert resp.status_code == 200
    assert resp.json() == {"connections": [], "count": 0}


def test_db_list_connections_is_reachable_with_the_bridge_token_only(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    env = make_daemon(_rich_connections(tmp_path))
    client: TestClient = env["client"]

    assert client.post(LIST_CONNECTIONS_URL, json={}).status_code == 401
    assert client.post(LIST_CONNECTIONS_URL, json={}, headers={"Authorization": "Bearer not-a-real-token"}).status_code == 401
    assert client.post(LIST_CONNECTIONS_URL, json={}, headers=env["panel_headers"]).status_code == 403

    # The declared schema has no parameters; anything else is refused instead of being ignored.
    assert (
        client.post(LIST_CONNECTIONS_URL, json={"connection": "ledger_mysql"}, headers=env["bridge_headers"]).status_code
        == 422
    )

    # Discovery stays one-way: the bridge token still cannot read the panel's connection list.
    assert client.get("/connections", headers=env["bridge_headers"]).status_code == 403


def test_sanitize_whitelists_db_list_connections_output() -> None:
    dirty = {
        "connections": [
            {
                "name": "ledger_mysql",
                "dialect": "mysql",
                "readOnly": True,
                "hasWriteCredential": True,
                "host": _DB_HOST,
                "port": 3306,
                "user": _DB_USER,
                "password": _DB_PASSWORD,
                "dsn": f"mysql://{_DB_USER}:{_DB_PASSWORD}@{_DB_HOST}:3306/ledger",
                "configPath": "/Users/someone/Library/Application Support/safe-data-daemon/config/connections.local.yaml",
                "url": "http://127.0.0.1:49210/bridge/tools/db_list_connections",
            },
            "not even a mapping",
            {"name": "analytics_pg", "dialect": "postgresql", "filePath": "/secret/vault/analytics.duckdb"},
        ],
        "count": 99,
        "localViewerUrl": "http://127.0.0.1:9999/view/leak",
    }

    clean = sanitize_tool_result("db_list_connections", dirty)

    assert clean == {
        "connections": [
            {"name": "ledger_mysql", "dialect": "mysql", "hasWriteCredential": True},
            {"name": "analytics_pg", "dialect": "postgresql", "hasWriteCredential": False},
        ],
        "count": 2,
    }
    assert sanitize_tool_result("db_list_connections", {"connections": [], "count": 0}) == {"connections": [], "count": 0}
    assert sanitize_tool_result("db_list_connections", {}) == {"connections": [], "count": 0}


def test_lookup_distinguishes_no_connections_from_an_unknown_alias(tmp_path: Path) -> None:
    with pytest.raises(NoConnectionsConfiguredError) as none_configured:
        DbService(connections={}).db_schema("ledger_mysql")
    assert isinstance(none_configured.value, ConnectionNotFoundError)
    assert none_configured.value.status_code == 404
    assert none_configured.value.code == "NO_CONNECTIONS_CONFIGURED"

    with pytest.raises(ConnectionNotFoundError) as unknown_alias:
        DbService(connections=ConnectionsConfig(connections=_rich_connections(tmp_path))).db_schema("guessed_alias")
    assert not isinstance(unknown_alias.value, NoConnectionsConfiguredError)
    assert unknown_alias.value.code == "connection_not_found"


def test_zero_connections_reports_no_connections_configured(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    template = _SAFE_MCP_ERROR_TEMPLATES["NO_CONNECTIONS_CONFIGURED"]

    for path, body in (
        ("/bridge/tools/db_schema", {"connection": "crm_sqlite"}),
        ("/bridge/tools/db_browse", {"connection": "crm_sqlite", "sql": "SELECT 1"}),
        ("/bridge/tools/db_query_masked", {"connection": "crm_sqlite", "sql": "SELECT 1"}),
        ("/bridge/tools/db_export_xlsx", {"connection": "crm_sqlite", "sql": "SELECT 1"}),
    ):
        resp = client.post(path, headers=env["bridge_headers"], json=body)
        assert resp.status_code == 404, path
        assert resp.json()["detail"]["code"] == "NO_CONNECTIONS_CONFIGURED", path
        assert _safe_mcp_error(resp) == ("NO_CONNECTIONS_CONFIGURED", template), path

    assert "connections.local.yaml" in template
    assert str(env["data_dir"]) not in template
    # No slash anywhere: the template can carry neither an absolute path nor a URL.
    assert "/" not in template


def test_unknown_alias_reports_connection_not_found_and_points_to_discovery(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    env = make_daemon(_rich_connections(tmp_path))

    resp = env["client"].post(
        "/bridge/tools/db_schema", headers=env["bridge_headers"], json={"connection": "guessed_alias"}
    )

    assert resp.status_code == 404
    assert resp.json()["detail"]["code"] == "connection_not_found"
    code, message = _safe_mcp_error(resp)
    assert (code, message) == ("CONNECTION_NOT_FOUND", _SAFE_MCP_ERROR_TEMPLATES["CONNECTION_NOT_FOUND"])
    assert "db_list_connections" in message
    # The daemon's own message echoes the guessed alias; only the compile-time template reaches the model.
    assert "guessed_alias" not in message


def test_xlsx_run_pipeline_test_dummy_is_unaffected_by_zero_connections(
    make_daemon: Callable[..., dict[str, Any]]
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    upload = client.post(
        "/datasets",
        headers=env["panel_headers"],
        files={
            "file": (
                "leads.xlsx",
                _make_leads_xlsx_bytes(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert upload.status_code == 200, upload.text
    payload = {
        "dataset_id": upload.json()["datasetId"],
        "duckdb_sql": "SELECT company, amount FROM raw_Leads",
        "target_connection": "ghost_alias",
        "target_table": "leads",
    }

    # test_dummy never touches the target DB, so an unresolvable target stays non-fatal.
    ok = client.post(
        "/bridge/tools/xlsx_run_pipeline", headers=env["bridge_headers"], json={**payload, "exec_mode": "test_dummy"}
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["stagingId"] is None
    assert ok.json()["stats"]["totalRows"] > 0

    # stage_real must still refuse to stage against a target it cannot resolve.
    blocked = client.post(
        "/bridge/tools/xlsx_run_pipeline", headers=env["bridge_headers"], json={**payload, "exec_mode": "stage_real"}
    )
    assert blocked.status_code == 404
