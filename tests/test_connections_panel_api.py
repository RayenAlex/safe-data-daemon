"""Tests for the panel-only connection management API: list, save, read-only test, and delete."""

from __future__ import annotations

import json
import io
import logging
import os
import sqlite3
import stat
import threading
import urllib.parse
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import openpyxl
import pytest
import yaml
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict

import duckdb

import safe_data_daemon.config as config
import safe_data_daemon.db_service as db_service
import safe_data_daemon.panel_api as panel_api
from safe_data_daemon.config import (
    ConnectionDsnExpansionError,
    ConnectionsConfig,
    ConnectionUpsertRequest,
    DatabaseConnectionConfig,
    RuntimeInfo,
    expand_dsn_env_vars,
    generate_token,
    load_config,
    load_connections_config,
)
from safe_data_daemon.daemon import create_app
from safe_data_daemon.engine.duckdb_runner import compute_staging_hash
from safe_data_daemon.panel_api import create_panel_router
from safe_data_daemon.state import StagingRecord, init_state, new_staging_id, reset_state

PASSWORD = "S3cret:p@ss/w0rd#1"
ENCODED_PASSWORD = urllib.parse.quote(PASSWORD, safe="")
WRITE_PASSWORD = "Wr!te-0nly_pa$$"
ENCODED_WRITE_PASSWORD = urllib.parse.quote(WRITE_PASSWORD, safe="")
USER = "ro_audit"
WRITE_USER = "rw_user"
DSN = f"mysql://{USER}:{ENCODED_PASSWORD}@192.168.82.190:3306/zjsf_prod_ro"
# A keyword (conninfo) string, with everything that must survive a rewrite as a URL.
PG_CONNINFO = (
    f"host=10.0.0.5 port=5433 dbname=ledger user={USER} password='{PASSWORD}' "
    "sslmode=verify-full sslrootcert=/etc/ssl/ca.crt options='-c statement_timeout=5000' "
    "application_name='ledger 50% #1'"
)
PG_WRITE_CONNINFO = (
    f"host=writer.internal port=5433 dbname=ledger user={WRITE_USER} password='{WRITE_PASSWORD}' "
    "sslmode=verify-full sslrootcert=/etc/ssl/ca.crt options='-c statement_timeout=5000'"
)
REENTER_PASSWORD = {
    "code": "invalid_connection_config",
    "message": "Password must be re-entered when changing host, port, database, or user",
}

# None of these may ever appear as a response key of the panel's connection endpoints.
FORBIDDEN_KEYS = ("password", "read_dsn", "write_dsn", "writePassword", "write_password", "dsn")
LIST_CONNECTIONS_URL = "/bridge/tools/db_list_connections"
OMIT = object()


@pytest.fixture()
def make_daemon(tmp_path: Path) -> Iterator[Callable[..., dict[str, Any]]]:
    """Build a TestClient app over its own data dir; `yaml_text` seeds connections.local.yaml by hand."""
    built = 0

    def _make(yaml_text: str | None = None) -> dict[str, Any]:
        nonlocal built
        data_dir = tmp_path / f"daemon-{built}"
        built += 1
        config_file = data_dir / "config" / "connections.local.yaml"
        if yaml_text is not None:
            config_file.parent.mkdir(parents=True)
            config_file.write_text(yaml_text, encoding="utf-8")
            if os.name == "posix":
                os.chmod(config_file, 0o600)
        runtime = RuntimeInfo(
            pid=12345,
            port=19878,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(data_dir),
        )
        state = init_state(load_config(data_dir=data_dir), runtime_info=runtime)
        return {
            "data_dir": data_dir,
            "config_file": config_file,
            "runtime": runtime,
            "state": state,
            "client": TestClient(create_app(state)),
            "panel_headers": {"Authorization": f"Bearer {runtime.panel_token}"},
            "bridge_headers": {"Authorization": f"Bearer {runtime.bridge_token}"},
        }

    yield _make
    reset_state()


class FakeCursor:
    def __init__(self, connection: "FakeConnection") -> None:
        self._connection = connection

    def __enter__(self) -> "FakeCursor":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def execute(self, sql: str, params: Any = None) -> None:
        self._connection.statements.append((sql, params))

    def fetchone(self) -> tuple[int]:
        return (self._connection.table_count,)

    def fetchall(self) -> list[tuple[str]]:
        return [("8000",)]


class FakeConnection:
    def __init__(self) -> None:
        self.statements: list[tuple[str, Any]] = []
        self.table_count = 7
        self.rolled_back = False
        self.closed = False

    def cursor(self) -> FakeCursor:
        return FakeCursor(self)

    def rollback(self) -> None:
        self.rolled_back = True

    def close(self) -> None:
        self.closed = True


@pytest.fixture()
def fake_drivers(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the MySQL and PostgreSQL openers; each opened connection and its DSN are recorded."""
    opened: list[dict[str, Any]] = []

    def _opener(dialect: str) -> Callable[..., FakeConnection]:
        def open_connection(dsn: str | None, params: Any, *, timeout: int) -> FakeConnection:
            connection = FakeConnection()
            opened.append(
                {"dialect": dialect, "dsn": dsn, "params": params, "timeout": timeout, "connection": connection}
            )
            return connection

        return open_connection

    monkeypatch.setattr(db_service, "_open_mysql_connection", _opener("mysql"))
    monkeypatch.setattr(db_service, "_open_postgres_connection", _opener("postgresql"))
    return opened


def _mysql_target(**overrides: Any) -> dict[str, Any]:
    """The where-and-who fields of the stored DSN, as the panel sends them back; no name, no password."""
    target: dict[str, Any] = {
        "dialect": "mysql",
        "host": "192.168.82.190",
        "port": 3306,
        "database": "zjsf_prod_ro",
        "user": USER,
    }
    target.update(overrides)
    return {key: value for key, value in target.items() if value is not OMIT}


def _mysql_body(name: str, **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"name": name, **_mysql_target(), "password": PASSWORD}
    body.update(overrides)
    return {key: value for key, value in body.items() if value is not OMIT}


def _expected_summary(**overrides: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "name": "zjsf-readonly",
        "dialect": "mysql",
        "hasWriteCredential": False,
        "host": "192.168.82.190",
        "port": 3306,
        "database": "zjsf_prod_ro",
        "user": USER,
        "sqlitePath": None,
        "hasPassword": True,
        "writeUser": None,
        "hasWritePassword": False,
        "maxRowsBrowse": 1000,
        "queryTimeoutSeconds": 30,
    }
    summary.update(overrides)
    return summary


def _secret_forms(*secrets: str) -> list[str]:
    """Every spelling of a secret that a careless response could echo."""
    forms: set[str] = set()
    for secret in secrets:
        forms.update((secret, urllib.parse.quote(secret, safe=""), json.dumps(secret)[1:-1]))
    return sorted(forms)


def _assert_no_secret(resp: Any, *secrets: str) -> None:
    for form in _secret_forms(*secrets):
        assert form not in resp.text, f"{resp.request.method} {resp.request.url.path} leaked a secret"


def _assert_no_secret_key(resp: Any) -> None:
    for key in FORBIDDEN_KEYS:
        assert f'"{key}"' not in resp.text, key


def _dsn_password(dsn: str) -> str | None:
    password = urllib.parse.urlsplit(dsn).password
    return urllib.parse.unquote(password) if password is not None else None


def _dsn_user(dsn: str) -> str | None:
    username = urllib.parse.urlsplit(dsn).username
    return urllib.parse.unquote(username) if username is not None else None


def _file_entries(env: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return yaml.safe_load(env["config_file"].read_text(encoding="utf-8"))["connections"]


def _list_panel(client: TestClient, env: dict[str, Any]) -> list[dict[str, Any]]:
    resp = client.get("/connections", headers=env["panel_headers"])
    assert resp.status_code == 200
    return resp.json()["connections"]


def _restart(env: dict[str, Any]) -> TestClient:
    """A fresh daemon over the same data dir: what the next process start would load."""
    state = init_state(load_config(data_dir=env["data_dir"]), runtime_info=env["runtime"])
    return TestClient(create_app(state))


def _without_duration(resp: Any) -> dict[str, Any]:
    result = dict(resp.json())
    duration_ms = result.pop("durationMs")
    assert isinstance(duration_ms, int) and duration_ms >= 0
    return result


def _create_sqlite_db(path: Path) -> None:
    """Three tables (one AUTOINCREMENT, which adds the internal sqlite_sequence table) and one view."""
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE customers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, amount REAL);
        CREATE TABLE payments (id INTEGER PRIMARY KEY, amount REAL);
        CREATE VIEW open_orders AS SELECT * FROM orders;
        """
    )
    conn.commit()
    conn.close()


def test_create_lists_and_survives_a_restart_with_a_private_file(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    config_file: Path = env["config_file"]

    created = client.post("/connections", headers=env["panel_headers"], json=_mysql_body("zjsf-readonly"))
    assert created.status_code == 200, created.text
    assert created.json() == {"ok": True, "connection": _expected_summary(), "connections": [_expected_summary()]}
    _assert_no_secret(created, PASSWORD, DSN)
    _assert_no_secret_key(created)

    # On disk: 0600 inside a 0700 directory, with no temp file left behind.
    if os.name == "posix":
        assert stat.S_IMODE(config_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(config_file.parent.stat().st_mode) == 0o700
    assert [entry.name for entry in config_file.parent.iterdir()] == [config_file.name]
    assert _file_entries(env)["zjsf-readonly"]["read_dsn"] == DSN

    # Hot: the panel, the bridge, and the daemon state all see it without a restart.
    assert _list_panel(client, env) == [_expected_summary()]
    assert client.post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={}).json()["count"] == 1
    assert env["state"].config.connections.get_connection("zjsf-readonly") is not None

    # And it is exactly what the next process start loads.
    assert _list_panel(_restart(env), env) == [_expected_summary()]


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_the_temp_file_holding_the_credentials_is_never_readable_by_others(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    env = make_daemon()
    # (directory, file name, mode) of the temp file at the moment it replaces the real file.
    seen: list[tuple[str, str, int]] = []
    real_replace = os.replace

    def _spying_replace(src: Any, dst: Any) -> None:
        seen.append((os.path.dirname(os.fspath(src)), os.path.basename(os.fspath(src)), stat.S_IMODE(os.stat(src).st_mode)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _spying_replace)

    saved = env["client"].post("/connections", headers=env["panel_headers"], json=_mysql_body("zjsf-readonly"))
    assert saved.status_code == 200, saved.text
    assert len(seen) == 1
    # Created next to the target (same filesystem, private directory), private from its very first byte.
    assert seen[0][0] == str(env["config_file"].parent)
    assert seen[0][1] != env["config_file"].name
    assert seen[0][2] == 0o600


def test_created_sqlite_connection_is_usable_by_bridge_tools_immediately(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    db_path = tmp_path / "crm.sqlite3"
    _create_sqlite_db(db_path)
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    saved = client.post(
        "/connections",
        headers=headers,
        json={"name": "crm", "dialect": "sqlite", "sqlitePath": str(db_path), "maxRowsBrowse": 10, "queryTimeoutSeconds": 5},
    )
    assert saved.status_code == 200, saved.text
    # Created from the panel, a sqlite connection is read-only: its file is not a write credential.
    assert saved.json()["connection"] == _expected_summary(
        name="crm",
        dialect="sqlite",
        hasWriteCredential=False,
        host=None,
        port=None,
        database=None,
        user=None,
        sqlitePath=str(db_path),
        hasPassword=False,
        maxRowsBrowse=10,
        queryTimeoutSeconds=5,
    )

    schema = client.post("/bridge/tools/db_schema", headers=env["bridge_headers"], json={"connection": "crm"})
    assert schema.status_code == 200, schema.text
    # db_schema lists tables and views alike, ordered by name.
    assert [table["name"] for table in schema.json()["tables"]] == ["customers", "open_orders", "orders", "payments"]


def test_edit_keeps_stored_passwords_and_untouched_settings(make_daemon: Callable[..., dict[str, Any]]) -> None:
    # Hand-written: a raw password, a mixed-case host, and no port. A rewrite would normalize all three.
    write_dsn = f"mysql://{WRITE_USER}:{WRITE_PASSWORD}@Db.Local/ledger"
    env = make_daemon(
        f"""
connections:
  zjsf-readonly:
    dialect: mysql
    read_dsn: "mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.1:3306/ledger"
    write_dsn: "{write_dsn}"
    ssl: true
    max_rows_browse: 250
    query_timeout_seconds: 45
"""
    )
    client: TestClient = env["client"]
    if os.name == "posix":
        # A hand edit that left the file world-readable: the next panel save tightens it again.
        os.chmod(env["config_file"], 0o644)

    # Blank passwords mean "keep what is stored"; limits left out mean "leave them alone".
    edited = client.post(
        "/connections",
        headers=env["panel_headers"],
        json=_mysql_body(
            "zjsf-readonly",
            previousName="zjsf-readonly",
            host="10.0.0.1",
            database="ledger",
            password="",
            writeUser=WRITE_USER,
            writePassword="",
        ),
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["connection"] == _expected_summary(
        host="10.0.0.1",
        database="ledger",
        hasWriteCredential=True,
        writeUser=WRITE_USER,
        hasWritePassword=True,
        maxRowsBrowse=250,
        queryTimeoutSeconds=45,
    )

    entry = _file_entries(env)["zjsf-readonly"]
    # Both passwords survived; the write DSN, not being what the edit touched, was not even rewritten.
    assert entry["read_dsn"] == f"mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.1:3306/ledger"
    assert entry["write_dsn"] == write_dsn
    assert entry["ssl"] is True
    assert (entry["max_rows_browse"], entry["query_timeout_seconds"]) == (250, 45)
    if os.name == "posix":
        assert stat.S_IMODE(env["config_file"].stat().st_mode) == 0o600
    _assert_no_secret(edited, PASSWORD, WRITE_PASSWORD)
    _assert_no_secret_key(edited)


def test_edit_keeps_env_placeholders_instead_of_the_expanded_secret(
    make_daemon: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    fake_drivers: list[dict[str, Any]],
) -> None:
    monkeypatch.setenv("LEDGER_PW", "env-s3cret")
    monkeypatch.setenv("SAFE_DATA_DB_LEDGER_PW", "env-s3cret")
    env = make_daemon(
        """
connections:
  ledger_mysql:
    dialect: mysql
    read_dsn: "mysql://ro_audit:${LEDGER_PW}@10.0.0.1:3306/ledger"
  mixed:
    dialect: mysql
    read_dsn: "mysql://ro_audit:${LEDGER_PW}-suffix@10.0.0.1/ledger"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    def _edit(name: str, **overrides: Any) -> None:
        edited = client.post(
            "/connections",
            headers=headers,
            # The account stays where it is: a stored password is only carried over for its own host and user.
            json=_mysql_body(
                name, previousName=name, host="10.0.0.1", database="ledger", password=OMIT, **overrides
            ),
        )
        assert edited.status_code == 200, edited.text

    # The file keeps the placeholders exactly as written: the secret only ever lives in the environment.
    _edit("ledger_mysql", queryTimeoutSeconds=45)
    _edit("mixed", maxRowsBrowse=25)
    assert _file_entries(env)["ledger_mysql"]["read_dsn"] == "mysql://ro_audit:${LEDGER_PW}@10.0.0.1:3306/ledger"
    assert _file_entries(env)["mixed"]["read_dsn"] == "mysql://ro_audit:${LEDGER_PW}-suffix@10.0.0.1:3306/ledger"
    assert _file_entries(env)["ledger_mysql"]["query_timeout_seconds"] == 45
    assert _file_entries(env)["mixed"]["max_rows_browse"] == 25
    assert "env-s3cret" not in env["config_file"].read_text(encoding="utf-8")
    listing = client.get("/connections", headers=headers)
    assert [item["name"] for item in listing.json()["connections"]] == ["ledger_mysql", "mixed"]
    assert [item["hasPassword"] for item in listing.json()["connections"]] == [True, True]
    _assert_no_secret(listing, "env-s3cret")

    # Typed in the panel, only a password that is exactly one ${SAFE_DATA_DB_*} placeholder is a placeholder;
    # anything else is literal, a ${...} under any other name included (see the environment variable tests).
    literal = client.post("/connections", headers=headers, json=_mysql_body("literal", password="${NOT_SET}-suffix"))
    assert literal.status_code == 200, literal.text
    assert (
        _file_entries(env)["literal"]["read_dsn"]
        == f"mysql://{USER}:%24%7BNOT_SET%7D-suffix@192.168.82.190:3306/zjsf_prod_ro"
    )
    by_env = client.post(
        "/connections",
        headers=headers,
        json=_mysql_body(
            "by_env", host="10.0.0.4", database="ledger", password="${SAFE_DATA_DB_LEDGER_PW}"
        ),
    )
    assert by_env.status_code == 200, by_env.text
    assert (
        _file_entries(env)["by_env"]["read_dsn"]
        == f"mysql://{USER}:${{SAFE_DATA_DB_LEDGER_PW}}@10.0.0.4:3306/ledger"
    )

    # Each resolves to the right password when a connection is actually opened.
    for name in ("ledger_mysql", "mixed", "literal", "by_env"):
        assert client.post("/connections/test", headers=headers, json={"existingName": name}).status_code == 200
    assert [_dsn_password(opened["dsn"]) for opened in fake_drivers] == [
        "env-s3cret",
        "env-s3cret-suffix",
        "${NOT_SET}-suffix",
        "env-s3cret",
    ]


def test_write_credential_is_kept_unless_cleared(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    created = client.post("/connections", headers=headers, json=_mysql_body("zjsf-readonly", writeUser=WRITE_USER))
    assert created.status_code == 200, created.text
    assert created.json()["connection"] == _expected_summary(
        hasWriteCredential=True, writeUser=WRITE_USER, hasWritePassword=False
    )

    # Leaving writeUser out of an edit does not drop the write account...
    kept = client.post(
        "/connections", headers=headers, json=_mysql_body("zjsf-readonly", previousName="zjsf-readonly", password=OMIT)
    )
    assert kept.status_code == 200, kept.text
    assert kept.json()["connection"]["hasWriteCredential"] is True
    assert _file_entries(env)["zjsf-readonly"]["write_dsn"] == f"mysql://{WRITE_USER}@192.168.82.190:3306/zjsf_prod_ro"

    # ...only the explicit flag does.
    cleared = client.post(
        "/connections",
        headers=headers,
        json=_mysql_body("zjsf-readonly", previousName="zjsf-readonly", password=OMIT, clearWriteCredential=True),
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["connection"] == _expected_summary()
    assert "write_dsn" not in _file_entries(env)["zjsf-readonly"]
    assert env["state"].config.connections.get_connection("zjsf-readonly").write_dsn is None

    orphan = client.post(
        "/connections", headers=headers, json=_mysql_body("other", writePassword=WRITE_PASSWORD)
    )
    assert orphan.status_code == 400
    assert orphan.json()["detail"]["code"] == "invalid_connection_config"
    _assert_no_secret(orphan, PASSWORD, WRITE_PASSWORD)


def test_rename_replaces_the_old_key_and_keeps_the_other_connections(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    for name in ("first", "second"):
        assert client.post("/connections", headers=headers, json=_mysql_body(name)).status_code == 200

    renamed = client.post(
        "/connections", headers=headers, json=_mysql_body("renamed", previousName="first", password=OMIT)
    )
    assert renamed.status_code == 200, renamed.text
    assert [item["name"] for item in renamed.json()["connections"]] == ["renamed", "second"]
    assert list(_file_entries(env)) == ["renamed", "second"]
    assert [item["name"] for item in _list_panel(client, env)] == ["renamed", "second"]
    # No remnant of the old key, and the rename carried the stored password over.
    assert _dsn_password(_file_entries(env)["renamed"]["read_dsn"]) == PASSWORD
    assert client.post("/connections/first/delete", headers=headers).status_code == 404

    # Creating over an existing name, or renaming onto one, is refused instead of overwriting credentials.
    for body in (_mysql_body("second"), _mysql_body("second", previousName="renamed")):
        conflict = client.post("/connections", headers=headers, json=body)
        assert conflict.status_code == 409
        assert conflict.json()["detail"]["code"] == "connection_already_exists"
    unknown = client.post("/connections", headers=headers, json=_mysql_body("x", previousName="ghost"))
    assert unknown.status_code == 404
    assert unknown.json()["detail"]["code"] == "connection_not_found"
    assert list(_file_entries(env)) == ["renamed", "second"]


def test_delete_removes_the_connection_and_hot_reloads(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    for name in ("keep", "drop"):
        assert client.post("/connections", headers=headers, json=_mysql_body(name)).status_code == 200

    deleted = client.post("/connections/drop/delete", headers=headers)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json() == {"ok": True, "deleted": True, "name": "drop", "connections": [_expected_summary(name="keep")]}
    assert list(_file_entries(env)) == ["keep"]
    assert [item["name"] for item in _list_panel(client, env)] == ["keep"]
    assert client.post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={}).json()["count"] == 1
    assert "drop" not in env["state"].config.connections.connections
    _assert_no_secret(deleted, PASSWORD)
    _assert_no_secret_key(deleted)

    for name in ("drop", "never-existed"):
        missing = client.post(f"/connections/{name}/delete", headers=headers)
        assert missing.status_code == 404
        assert missing.json()["detail"]["code"] == "connection_not_found"
    assert list(_file_entries(env)) == ["keep"]


def test_sqlite_test_counts_tables_and_views_on_a_real_database(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    db_path = tmp_path / "crm.sqlite3"
    _create_sqlite_db(db_path)
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # A draft is tested without being saved.
    draft = client.post("/connections/test", headers=headers, json={"dialect": "sqlite", "sqlitePath": str(db_path)})
    assert draft.status_code == 200, draft.text
    assert _without_duration(draft) == {"ok": True, "dialect": "sqlite", "tableCount": 4, "readOnlyVerified": True}
    assert not env["config_file"].exists()
    assert _list_panel(client, env) == []

    assert (
        client.post(
            "/connections", headers=headers, json={"name": "crm", "dialect": "sqlite", "sqlitePath": str(db_path)}
        ).status_code
        == 200
    )
    saved = client.post("/connections/test", headers=headers, json={"existingName": "crm"})
    assert saved.status_code == 200, saved.text
    # sqlite_sequence is internal: the count is the three user tables plus the view.
    assert _without_duration(saved) == {"ok": True, "dialect": "sqlite", "tableCount": 4, "readOnlyVerified": True}


def test_sqlite_test_failure_reports_a_sanitized_reason(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    missing_path = tmp_path / "S3cret-in-the-path" / "missing.sqlite3"

    failed = client.post(
        "/connections/test", headers=headers, json={"dialect": "sqlite", "sqlitePath": str(missing_path)}
    )
    assert failed.status_code == 200, failed.text
    assert _without_duration(failed) == {
        "ok": False,
        "code": "CONNECTION_TEST_FAILED",
        "message": "Could not open database file: unable to open database file",
        "dialect": "sqlite",
        "readOnlyVerified": False,
    }

    # A draft that is not even a valid setting is a 400, not a failed test.
    relative = client.post("/connections/test", headers=headers, json={"dialect": "sqlite", "sqlitePath": "relative.db"})
    assert relative.status_code == 400
    assert relative.json()["detail"]["code"] == "invalid_connection_config"


def test_mysql_and_postgresql_tests_open_a_bounded_read_only_connection_and_close_it(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]]
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    assert (
        client.post(
            "/connections", headers=headers, json=_mysql_body("ledger_mysql", queryTimeoutSeconds=300)
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/connections",
            headers=headers,
            json={
                "name": "ledger_pg",
                "dialect": "postgresql",
                "host": "::1",
                "port": 5433,
                "database": "ledger",
                "user": USER,
                "password": PASSWORD,
            },
        ).status_code
        == 200
    )

    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert tested.status_code == 200, tested.text
    assert _without_duration(tested) == {"ok": True, "dialect": "mysql", "tableCount": 7, "readOnlyVerified": True}
    mysql = fake_drivers[-1]
    # The stored 300s limit never reaches the probe: the whole test is bounded to 8 seconds.
    assert (mysql["dialect"], mysql["dsn"], mysql["timeout"]) == ("mysql", DSN, 8)
    assert [sql for sql, _ in mysql["connection"].statements] == [
        "SET TRANSACTION READ ONLY",
        "START TRANSACTION READ ONLY",
        "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE()",
    ]
    assert (mysql["connection"].rolled_back, mysql["connection"].closed) == (True, True)

    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_pg"})
    assert tested.status_code == 200, tested.text
    assert _without_duration(tested) == {"ok": True, "dialect": "postgresql", "tableCount": 7, "readOnlyVerified": True}
    postgres = fake_drivers[-1]
    assert (postgres["dialect"], postgres["timeout"]) == ("postgresql", 8)
    assert _dsn_password(postgres["dsn"]) == PASSWORD
    statements = postgres["connection"].statements
    assert [sql for sql, _ in statements] == [
        "BEGIN TRANSACTION READ ONLY",
        "SELECT set_config('statement_timeout', %s, true)",
        "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = %s",
    ]
    # The statement timeout is whatever is left of the 8s budget after connecting.
    assert 0 < int(statements[1][1][0]) <= 8000
    assert statements[2][1] == ("public",)
    assert (postgres["connection"].rolled_back, postgres["connection"].closed) == (True, True)


@pytest.mark.parametrize(
    ("exc", "category"),
    [
        (RuntimeError(1045, "Access denied for user 'ro_audit'@'192.168.82.190' (using password: YES)"), "Authentication failed"),
        (
            RuntimeError(2003, "Can't connect to MySQL server on '192.168.82.190' ([Errno 61] Connection refused)"),
            "Connection refused or unreachable",
        ),
        (RuntimeError('connection failed: FATAL:  database "ledger" does not exist'), "Database not found"),
        (RuntimeError("connection timed out"), "Timed out"),
        (RuntimeError("unable to open database file"), "Could not open database file"),
        (RuntimeError("something no pattern knows"), "Connection failed"),
    ],
)
def test_a_failed_test_names_the_cause_without_the_stored_secret(
    make_daemon: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
    category: str,
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    assert client.post("/connections", headers=headers, json=_mysql_body("ledger_mysql")).status_code == 200

    def _failing_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise exc

    monkeypatch.setattr(db_service, "_open_mysql_connection", _failing_opener)

    failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    result = _without_duration(failed)
    assert result["message"].startswith(category + ": "), result["message"]
    result["message"] = "<scrubbed driver text>"
    assert result == {
        "ok": False,
        "code": "CONNECTION_TEST_FAILED",
        "message": "<scrubbed driver text>",
        "dialect": "mysql",
        "readOnlyVerified": False,
    }
    _assert_no_secret(failed, PASSWORD, DSN)


def test_a_driver_that_prints_the_dsn_is_scrubbed_from_responses_and_logs(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    assert client.post("/connections", headers=headers, json=_mysql_body("ledger_mysql")).status_code == 200

    def _leaky_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        # The worst case: a driver echoing the connection string in several spellings.
        raise RuntimeError(
            f'missing "=" after "{PASSWORD}" in connection info string\nfor {dsn}; '
            f'password={PASSWORD} ; "{dsn}" ; {ENCODED_PASSWORD}'
        )

    monkeypatch.setattr(db_service, "_open_mysql_connection", _leaky_opener)

    with caplog.at_level(logging.INFO):
        failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    assert failed.json()["message"] == (
        "Connection failed: missing \"<redacted>\" after \"<redacted>\" in connection info string for <redacted-dsn>; "
        "password=<redacted> ; \"<redacted>\" ; <redacted>"
    )
    _assert_no_secret(failed, PASSWORD, DSN)
    for form in _secret_forms(PASSWORD, DSN):
        assert form not in "\n".join(record.getMessage() for record in caplog.records), form


def test_invalid_requests_are_rejected_without_echoing_the_password(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    schema_errors = [  # refused by the request schema
        ("/connections", {"dialect": "mysql", "password": PASSWORD}),  # a missing field echoes the whole body by default
        ("/connections", {"name": "x", "dialect": "mysql", "port": 70000, "password": PASSWORD}),
        ("/connections", {"name": "x", "dialect": "oracle", "password": PASSWORD}),
        ("/connections", {"name": "bad name", "dialect": "mysql", "password": PASSWORD}),
        ("/connections", {"name": "x" * 65, "dialect": "mysql", "password": PASSWORD}),
        ("/connections", {"name": "x", "dialect": "mysql", "password": PASSWORD * 300}),  # the field value is the input
        ("/connections", [PASSWORD]),  # a body that is not an object is the input
        ("/connections", {"name": "x", "dialect": "sqlite", "sqlitePath": "/tmp/x.db", "password": PASSWORD, "oops": 1}),
        ("/connections/test", {"existingName": "x", "unknown": PASSWORD}),
    ]
    for path, body in schema_errors:
        rejected = client.post(path, headers=headers, json=body)
        assert rejected.status_code == 422, (path, body)
        _assert_no_secret(rejected, PASSWORD)
        assert all("input" not in error for error in rejected.json()["detail"])

    setting_errors = [  # well-formed requests whose settings do not hold up
        ("/connections", _mysql_body("x", host=OMIT)),
        ("/connections", _mysql_body("x", database=OMIT, user=OMIT)),
        ("/connections", _mysql_body("x", host="host/with/slash")),
        ("/connections", _mysql_body("x", database="db/with/slash")),
        ("/connections", {"name": "x", "dialect": "sqlite"}),
        ("/connections", {"name": "x", "dialect": "sqlite", "sqlitePath": "relative/x.db"}),
        ("/connections", {"name": "x", "dialect": "sqlite", "sqlitePath": "/tmp/\u0000x.db"}),
        ("/connections", {"name": "x", "dialect": "sqlite", "sqlitePath": "/tmp/x.db", "host": "h", "password": PASSWORD}),
        ("/connections", _mysql_body("x", sqlitePath="/tmp/x.db")),
        ("/connections/test", {"dialect": "mysql", "host": "h", "database": "d", "user": "u", "password": PASSWORD, "sqlitePath": "/tmp/x.db"}),
        ("/connections/test", {"dialect": "sqlite", "sqlitePath": "/tmp/x.db", "password": PASSWORD}),
        ("/connections/test", {"existingName": "x", "host": "h", "password": PASSWORD}),
        ("/connections/test", {"password": PASSWORD}),
        ("/connections/test", {}),
    ]
    for path, body in setting_errors:
        rejected = client.post(path, headers=headers, json=body)
        assert rejected.status_code == 400, (path, body)
        assert rejected.json()["detail"]["code"] == "invalid_connection_config", (path, body)
        _assert_no_secret(rejected, PASSWORD)

    # Nothing invalid reached the file.
    assert not env["config_file"].exists()


@pytest.mark.parametrize(
    "broken",
    [
        'connections:\n  keep:\n    dialect: mysql\n    read_dsn: "unbalanced\n',
        f"connections:\n  keep:\n    dialect: mysql\n    read_dsn: \"{DSN}\"\n    max_rows_browse: 0\n",
        "connections:\n  keep:\n    dialect: mysql\n    read_dsn: 123\n",
    ],
)
def test_an_unreadable_config_is_refused_and_left_untouched(
    make_daemon: Callable[..., dict[str, Any]], broken: str
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    assert client.post("/connections", headers=headers, json=_mysql_body("keep")).status_code == 200
    # A hand edit made after startup broke the file.
    env["config_file"].write_text(broken, encoding="utf-8")

    for resp in (
        client.post("/connections", headers=headers, json=_mysql_body("another")),
        client.post("/connections/keep/delete", headers=headers),
    ):
        assert resp.status_code == 409
        assert resp.json()["detail"]["code"] == "connections_config_unreadable"
        _assert_no_secret(resp, PASSWORD, DSN)

    assert env["config_file"].read_text(encoding="utf-8") == broken


def test_bridge_token_is_rejected_and_the_bridge_list_stays_minimal(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    db_path = tmp_path / "secret-crm.sqlite3"
    _create_sqlite_db(db_path)
    assert (
        client.post(
            "/connections",
            headers=headers,
            json=_mysql_body("zjsf-readonly", writeUser=WRITE_USER, writePassword=WRITE_PASSWORD),
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/connections", headers=headers, json={"name": "crm", "dialect": "sqlite", "sqlitePath": str(db_path)}
        ).status_code
        == 200
    )

    management_calls = (
        ("GET", "/connections", None),
        ("POST", "/connections", _mysql_body("sneaky")),
        ("POST", "/connections/test", {"existingName": "zjsf-readonly"}),
        ("POST", "/connections/zjsf-readonly/delete", None),
    )
    for method, path, body in management_calls:
        forbidden = client.request(method, path, headers=env["bridge_headers"], json=body)
        assert forbidden.status_code == 403, (method, path)
        _assert_no_secret(forbidden, PASSWORD, WRITE_PASSWORD)
    for method, path, body in management_calls:
        assert client.request(method, path, json=body).status_code == 401, (method, path)
    assert [item["name"] for item in _list_panel(client, env)] == ["zjsf-readonly", "crm"]

    # The bridge still learns nothing beyond the name, the dialect, and whether a write account exists.
    listed = client.post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={})
    assert listed.status_code == 200
    assert listed.json() == {
        "connections": [
            {"name": "zjsf-readonly", "dialect": "mysql", "readOnly": True, "hasWriteCredential": True},
            {"name": "crm", "dialect": "sqlite", "readOnly": True, "hasWriteCredential": False},
        ],
        "count": 2,
    }
    lowered = listed.text.lower()
    for private in (
        PASSWORD.lower(),
        urllib.parse.quote(WRITE_PASSWORD, safe="").lower(),
        USER,
        WRITE_USER,
        "192.168.82.190",
        "zjsf_prod_ro",
        "secret-crm.sqlite3",
        str(db_path).lower(),
        "haspassword",
        "sqlitepath",
        "writeuser",
    ):
        assert private not in lowered, private


def test_no_endpoint_response_ever_carries_a_password_or_dsn(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    responses: list[Any] = []

    def _record(resp: Any, expected: int = 200) -> None:
        assert resp.status_code == expected, resp.text
        responses.append(resp)

    _record(
        client.post(
            "/connections",
            headers=headers,
            json=_mysql_body("zjsf-readonly", writeUser=WRITE_USER, writePassword=WRITE_PASSWORD),
        )
    )
    _record(
        client.post(
            "/connections",
            headers=headers,
            json=_mysql_body("zjsf-renamed", previousName="zjsf-readonly", host="10.0.0.9", port=OMIT, writeUser=WRITE_USER),
        )
    )
    _record(client.get("/connections", headers=headers))
    _record(client.post("/connections/test", headers=headers, json={"existingName": "zjsf-renamed"}))

    def _leaky_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise RuntimeError(f"connection refused for {dsn} (password {PASSWORD})")

    monkeypatch.setattr(db_service, "_open_mysql_connection", _leaky_opener)
    _record(client.post("/connections/test", headers=headers, json={"existingName": "zjsf-renamed"}))
    on_disk = env["config_file"].read_text(encoding="utf-8")
    _record(client.post("/connections/zjsf-renamed/delete", headers=headers))
    _record(client.get("/connections", headers=headers))

    for resp in responses:
        _assert_no_secret(resp, PASSWORD, WRITE_PASSWORD, DSN)
        _assert_no_secret_key(resp)
    # The secrets were on disk the whole time (write-only), and the leaky driver really was asked.
    assert ENCODED_PASSWORD in on_disk
    assert urllib.parse.quote(WRITE_PASSWORD, safe="") in on_disk
    assert responses[4].json()["message"].startswith("Connection refused or unreachable: ")


def test_concurrent_saves_do_not_lose_each_other(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    names = [f"conn-{index}" for index in range(8)]
    start = threading.Barrier(len(names))

    def _save(name: str) -> int:
        start.wait(timeout=10)
        return client.post("/connections", headers=env["panel_headers"], json=_mysql_body(name)).status_code

    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        assert list(pool.map(_save, names)) == [200] * len(names)

    assert sorted(_file_entries(env)) == sorted(names)
    assert sorted(item["name"] for item in _list_panel(client, env)) == sorted(names)
    assert sorted(env["state"].config.connections.connections) == sorted(names)


def test_save_and_reload_wait_for_the_connection_lock(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    _list_panel(client, env)
    service = client.app.state.db_service
    finished = {"reloaded": threading.Event(), "saved": threading.Event()}
    failures: list[BaseException] = []

    def _guarded(event: str, action: Callable[[], Any]) -> None:
        try:
            action()
        except BaseException as exc:
            failures.append(exc)
        finally:
            finished[event].set()

    def _reload() -> None:
        service.reload_connections(ConnectionsConfig())

    def _save() -> None:
        service.save_connection(ConnectionUpsertRequest.model_validate(_mysql_body("racy")))

    # Stand in for a save that is half-way through its read-modify-write of the file.
    with service._connections_lock:
        workers = [
            threading.Thread(target=_guarded, args=("reloaded", _reload)),
            threading.Thread(target=_guarded, args=("saved", _save)),
        ]
        for worker in workers:
            worker.start()
        # Neither may read the file while the lock is held, so neither can get here.
        assert not finished["reloaded"].wait(0.3)
        assert not finished["saved"].wait(0.3)

    for worker in workers:
        worker.join(timeout=10)
        assert not worker.is_alive()
    assert failures == []
    assert "racy" in _file_entries(env)


def test_a_postgres_conninfo_string_is_summarized_and_edited_without_leaking_its_password(
    make_daemon: Callable[..., dict[str, Any]]
) -> None:
    env = make_daemon(
        f"""
connections:
  ledger_pg:
    dialect: postgresql
    read_dsn: "host=10.0.0.5 port=5433 dbname=ledger user={USER} password='{PASSWORD}'"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    listing = client.get("/connections", headers=headers)
    assert listing.json() == {
        "connections": [
            _expected_summary(name="ledger_pg", dialect="postgresql", host="10.0.0.5", port=5433, database="ledger")
        ]
    }
    _assert_no_secret(listing, PASSWORD)
    _assert_no_secret_key(listing)

    # Editing rewrites it as a URL and carries the password over, without the form ever containing it.
    edited = client.post(
        "/connections",
        headers=headers,
        json={
            "name": "ledger_pg",
            "previousName": "ledger_pg",
            "dialect": "postgresql",
            "host": "10.0.0.5",
            "port": 5433,
            "database": "ledger",
            "user": USER,
            "maxRowsBrowse": 50,
        },
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["connection"] == _expected_summary(
        name="ledger_pg", dialect="postgresql", host="10.0.0.5", port=5433, database="ledger", maxRowsBrowse=50
    )
    read_dsn = _file_entries(env)["ledger_pg"]["read_dsn"]
    assert read_dsn == f"postgresql://{USER}:{ENCODED_PASSWORD}@10.0.0.5:5433/ledger"
    _assert_no_secret(edited, PASSWORD)

    # Its own host is the only one the stored password is carried over to.
    elsewhere = client.post(
        "/connections",
        headers=headers,
        json={
            "name": "ledger_pg",
            "previousName": "ledger_pg",
            "dialect": "postgresql",
            "host": "10.0.0.6",
            "port": 5433,
            "database": "ledger",
            "user": USER,
        },
    )
    assert elsewhere.status_code == 400
    assert elsewhere.json()["detail"] == REENTER_PASSWORD
    assert _file_entries(env)["ledger_pg"]["read_dsn"] == read_dsn
    _assert_no_secret(elsewhere, PASSWORD)


def test_an_unresolved_env_placeholder_is_reported_by_the_connection_test(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LEDGER_PW", raising=False)
    monkeypatch.delenv("SAFE_DATA_DB_LEDGER_PW", raising=False)
    env = make_daemon(
        """
connections:
  ledger_mysql:
    dialect: mysql
    read_dsn: "mysql://ro_audit:${LEDGER_PW}@10.0.0.1:3306/ledger"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # A saved connection...
    saved = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert saved.status_code == 200, saved.text
    assert _without_duration(saved) == {
        "ok": False,
        "code": "CONNECTION_TEST_FAILED",
        "message": "Environment variable not set in the daemon environment: ${LEDGER_PW}",
        "dialect": "mysql",
        "readOnlyVerified": False,
    }
    # ...and a draft that uses a placeholder: typed in the panel, it has to be a SAFE_DATA_DB_* variable.
    draft = client.post(
        "/connections/test",
        headers=headers,
        json={
            "dialect": "mysql",
            "host": "10.0.0.1",
            "port": 3306,
            "database": "ledger",
            "user": USER,
            "password": "${SAFE_DATA_DB_LEDGER_PW}",
        },
    )
    assert draft.status_code == 200, draft.text
    assert _without_duration(draft) == {
        "ok": False,
        "code": "CONNECTION_TEST_FAILED",
        "message": "Environment variable not set in the daemon environment: ${SAFE_DATA_DB_LEDGER_PW}",
        "dialect": "mysql",
        "readOnlyVerified": False,
    }
    assert fake_drivers == []


def test_summary_fills_in_default_ports_and_flags_credentials_it_cannot_read(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    env = make_daemon(
        f"""
connections:
  mysql_defaults:
    dialect: mysql
    read_dsn: "mysql://{USER}@db.internal/ledger"
  pg_uri:
    dialect: postgresql
    read_dsn: "postgresql://{USER}:{ENCODED_PASSWORD}@db.internal/ledger?sslmode=require"
    write_dsn: "postgresql://{WRITE_USER}@db.internal:5433/ledger"
  crm_sqlite:
    dialect: sqlite
    read_dsn: "file:{tmp_path}/vault db/crm.sqlite?mode=ro"
  odd:
    dialect: mysql
    read_dsn: "mysql://{USER}:pa/ss@db.internal/ledger"
"""
    )
    client: TestClient = env["client"]

    listed = client.get("/connections", headers=env["panel_headers"])
    assert listed.status_code == 200, listed.text
    assert listed.json() == {
        "connections": [
            _expected_summary(name="mysql_defaults", host="db.internal", database="ledger", hasPassword=False),
            _expected_summary(
                name="pg_uri",
                dialect="postgresql",
                host="db.internal",
                port=5432,
                database="ledger",
                hasWriteCredential=True,
                writeUser=WRITE_USER,
            ),
            _expected_summary(
                name="crm_sqlite",
                dialect="sqlite",
                hasWriteCredential=False,
                host=None,
                port=None,
                database=None,
                user=None,
                sqlitePath=f"{tmp_path}/vault db/crm.sqlite",
                hasPassword=False,
            ),
            # A DSN that cannot be split safely reports no location, but never claims "no password".
            _expected_summary(name="odd", host=None, port=None, database=None, user=None),
        ]
    }
    _assert_no_secret(listed, PASSWORD)
    _assert_no_secret_key(listed)

    # An edit must not silently drop the query string that carries the TLS setting.
    edited = client.post(
        "/connections",
        headers=env["panel_headers"],
        json={
            "name": "pg_uri",
            "previousName": "pg_uri",
            "dialect": "postgresql",
            "host": "db.internal",
            "database": "ledger",
            "user": USER,
        },
    )
    assert edited.status_code == 200, edited.text
    assert _file_entries(env)["pg_uri"]["read_dsn"].endswith("@db.internal:5432/ledger?sslmode=require")


def test_connection_test_rejects_mixed_modes_and_unknown_connections(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    nothing = client.post("/connections/test", headers=headers, json={"existingName": "x"})
    assert nothing.status_code == 404
    assert nothing.json()["detail"]["code"] == "NO_CONNECTIONS_CONFIGURED"

    assert client.post("/connections", headers=headers, json=_mysql_body("ledger_mysql")).status_code == 200
    unknown = client.post("/connections/test", headers=headers, json={"existingName": "ghost"})
    assert unknown.status_code == 404
    assert unknown.json()["detail"]["code"] == "connection_not_found"
    unknown_draft = client.post(
        "/connections/test",
        headers=headers,
        json={"dialect": "mysql", "host": "10.0.0.1", "database": "zjsf_prod_ro", "user": USER, "existingName": "ghost"},
    )
    assert unknown_draft.status_code == 404


def test_an_edit_never_moves_the_write_account_to_the_read_host(make_daemon: Callable[..., dict[str, Any]]) -> None:
    # Hand-written: a raw password, a mixed-case host, and (on its own host) no port, so that any rewrite shows.
    # The panel's host field says where the read account lives; it knows nothing about where the write account lives.
    write_dsn = f"mysql://{WRITE_USER}:{WRITE_PASSWORD}@Writer.Internal/ledger?charset=utf8mb4"
    shared_write_dsn = f"mysql://{WRITE_USER}:{WRITE_PASSWORD}@Db.Local:3306/ledger"
    env = make_daemon(
        f"""
connections:
  ledger:
    dialect: mysql
    read_dsn: "mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.1:3306/ledger"
    write_dsn: "{write_dsn}"
  shared_host:
    dialect: mysql
    read_dsn: "mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.1:3306/ledger"
    write_dsn: "{shared_write_dsn}"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # The read account moves; the write account stays exactly as written, whether it lives elsewhere or
    # happened to share the read account's former host.
    for name, stored in (("ledger", write_dsn), ("shared_host", shared_write_dsn)):
        edited = client.post(
            "/connections",
            headers=headers,
            json=_mysql_body(
                name,
                previousName=name,
                host="10.0.0.9",
                port=3307,
                database="ledger_v2",
                writeUser=WRITE_USER,
                writePassword="",
            ),
        )
        assert edited.status_code == 200, edited.text
        entry = _file_entries(env)[name]
        assert entry["read_dsn"] == f"mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.9:3307/ledger_v2"
        assert entry["write_dsn"] == stored
        assert edited.json()["connection"] == _expected_summary(
            name=name,
            host="10.0.0.9",
            port=3307,
            database="ledger_v2",
            hasWriteCredential=True,
            writeUser=WRITE_USER,
            hasWritePassword=True,
        )

    # Another write user, or a new write password, rebuilds the DSN on that same write target: its own host,
    # port, database, and parameters, the stored password's spelling included.
    moved = {"host": "10.0.0.9", "port": 3307, "database": "ledger_v2"}
    reusered = client.post(
        "/connections",
        headers=headers,
        json=_mysql_body("ledger", previousName="ledger", password="", writeUser="rw_new", writePassword="", **moved),
    )
    assert reusered.status_code == 200, reusered.text
    assert (
        _file_entries(env)["ledger"]["write_dsn"]
        == f"mysql://rw_new:{WRITE_PASSWORD}@writer.internal/ledger?charset=utf8mb4"
    )
    rekeyed = client.post(
        "/connections",
        headers=headers,
        json=_mysql_body("ledger", previousName="ledger", password="", writeUser="rw_new", writePassword="N3w-pass", **moved),
    )
    assert rekeyed.status_code == 200, rekeyed.text
    assert _file_entries(env)["ledger"]["write_dsn"] == "mysql://rw_new:N3w-pass@writer.internal/ledger?charset=utf8mb4"
    for resp in (reusered, rekeyed):
        _assert_no_secret(resp, PASSWORD, WRITE_PASSWORD, "N3w-pass")
        _assert_no_secret_key(resp)


def test_a_postgres_conninfo_string_keeps_its_tls_settings_and_options_when_rewritten_as_a_url(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]]
) -> None:
    env = make_daemon(
        f"""
connections:
  ledger_pg:
    dialect: postgresql
    read_dsn: "{PG_CONNINFO}"
    write_dsn: "{PG_WRITE_CONNINFO}"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    def _pg_body(**overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": "ledger_pg",
            "previousName": "ledger_pg",
            "dialect": "postgresql",
            "host": "10.0.0.5",
            "port": 5433,
            "database": "ledger",
            "user": USER,
        }
        body.update(overrides)
        return body

    def _query_of(dsn: str) -> dict[str, str]:
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(dsn).query))

    # Saved again as is, the keyword string becomes a URL; what libpq reads out of it has not changed.
    resaved = client.post("/connections", headers=headers, json=_pg_body(maxRowsBrowse=50))
    assert resaved.status_code == 200, resaved.text
    read_dsn = _file_entries(env)["ledger_pg"]["read_dsn"]
    assert read_dsn.startswith(f"postgresql://{USER}:")
    assert conninfo_to_dict(read_dsn) == conninfo_to_dict(PG_CONNINFO)
    assert _query_of(read_dsn) == {
        "sslmode": "verify-full",
        "sslrootcert": "/etc/ssl/ca.crt",
        "options": "-c statement_timeout=5000",
        "application_name": "ledger 50% #1",
    }

    # Neither after the read account moves to another host, with its password typed again...
    moved = client.post("/connections", headers=headers, json=_pg_body(host="10.0.0.6", password=PASSWORD))
    assert moved.status_code == 200, moved.text
    read_dsn = _file_entries(env)["ledger_pg"]["read_dsn"]
    assert conninfo_to_dict(read_dsn) == {**conninfo_to_dict(PG_CONNINFO), "host": "10.0.0.6"}

    # ...and the test probe is opened with exactly that DSN.
    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_pg"})
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True
    assert fake_drivers[-1]["dsn"] == read_dsn

    # The write account, rebuilt for another user on its own host, keeps them too.
    reusered = client.post("/connections", headers=headers, json=_pg_body(host="10.0.0.6", writeUser="rw_new"))
    assert reusered.status_code == 200, reusered.text
    write_dsn = _file_entries(env)["ledger_pg"]["write_dsn"]
    assert conninfo_to_dict(write_dsn) == {**conninfo_to_dict(PG_WRITE_CONNINFO), "user": "rw_new"}
    for resp in (resaved, moved, tested, reusered):
        _assert_no_secret(resp, PASSWORD, WRITE_PASSWORD, PG_CONNINFO, PG_WRITE_CONNINFO)
        _assert_no_secret_key(resp)


@pytest.mark.parametrize("stored_as", ["conninfo", "url"])
def test_a_stored_hostaddr_is_kept_for_its_own_host_and_dropped_when_the_host_changes(
    make_daemon: Callable[..., dict[str, Any]], stored_as: str
) -> None:
    # libpq connects to hostaddr; host is what it verifies the certificate against and what the panel shows.
    if stored_as == "conninfo":
        stored = f"host=db.example.com hostaddr=10.0.0.5 port=5432 dbname=ledger user={USER} password='{PASSWORD}' sslmode=verify-full"
    else:
        stored = f"postgresql://{USER}:{ENCODED_PASSWORD}@db.example.com:5432/ledger?sslmode=verify-full&hostaddr=10.0.0.5"
    env = make_daemon(f'connections:\n  ledger:\n    dialect: postgresql\n    read_dsn: "{stored}"\n')
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    def _edit(**overrides: Any) -> dict[str, Any]:
        return {
            "name": "ledger",
            "previousName": "ledger",
            "dialect": "postgresql",
            "port": 5432,
            "database": "ledger",
            "user": USER,
            **overrides,
        }

    # While the form names the same host, the pinned address stays with it.
    kept = client.post("/connections", headers=headers, json=_edit(host="db.example.com"))
    assert kept.status_code == 200, kept.text
    assert conninfo_to_dict(_file_entries(env)["ledger"]["read_dsn"]) == conninfo_to_dict(stored)

    # Once it names another one, the connection must go there: the old address would otherwise still be used.
    moved = client.post("/connections", headers=headers, json=_edit(host="db2.example.com", password=PASSWORD))
    assert moved.status_code == 200, moved.text
    read_dsn = _file_entries(env)["ledger"]["read_dsn"]
    assert conninfo_to_dict(read_dsn) == {
        "host": "db2.example.com",
        "port": "5432",
        "dbname": "ledger",
        "user": USER,
        "password": PASSWORD,
        "sslmode": "verify-full",
    }
    assert "hostaddr" not in read_dsn
    for resp in (kept, moved):
        _assert_no_secret(resp, PASSWORD)


@pytest.mark.parametrize(
    ("dialect", "read_dsn", "write_dsn", "target", "same_user_status"),
    [
        (
            "postgresql",
            f"host=10.0.0.5 port=5432 dbname=ledger user={USER} password='{PASSWORD}'",
            f"dbname=ledger user={WRITE_USER} password='{WRITE_PASSWORD}' sslmode=verify-full",
            {"host": "10.0.0.5", "port": 5432, "database": "ledger", "user": USER},
            200,
        ),
        (
            "mysql",
            f"mysql://{USER}:{ENCODED_PASSWORD}@10.0.0.1:3306/ledger",
            f"mysql://{WRITE_USER}:pa/ss@10.0.0.1:3306/ledger",
            {"host": "10.0.0.1", "port": 3306, "database": "ledger", "user": USER},
            400,
        ),
    ],
    ids=["write-account-on-a-local-socket", "write-password-the-panel-cannot-locate"],
)
def test_a_stored_write_password_is_never_rebuilt_on_the_read_host(
    make_daemon: Callable[..., dict[str, Any]],
    dialect: str,
    read_dsn: str,
    write_dsn: str,
    target: dict[str, Any],
    same_user_status: int,
) -> None:
    env = make_daemon(
        f'connections:\n  ledger:\n    dialect: {dialect}\n    read_dsn: "{read_dsn}"\n    write_dsn: "{write_dsn}"\n'
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    def _edit(**overrides: Any) -> dict[str, Any]:
        return {"name": "ledger", "previousName": "ledger", "dialect": dialect, **target, **overrides}

    uneditable = {
        "code": "invalid_connection_config",
        "message": (
            "The stored write credential cannot be rebuilt from the panel; "
            "edit connections.local.yaml by hand or clear it with clearWriteCredential"
        ),
    }

    # The same user: kept as written where the panel can read who it is, refused where it cannot.
    same = client.post("/connections", headers=headers, json=_edit(writeUser=WRITE_USER))
    assert same.status_code == same_user_status, same.text
    assert _file_entries(env)["ledger"]["write_dsn"] == write_dsn

    # Another write user: refused. This credential has no host of its own to be rebuilt on (a local socket,
    # or a DSN the panel cannot read), and the read account's host is never taken for one.
    refused = client.post("/connections", headers=headers, json=_edit(writeUser="rw_new"))
    assert refused.status_code == 400, refused.text
    assert refused.json()["detail"] == uneditable
    assert _file_entries(env)["ledger"]["write_dsn"] == write_dsn

    # A password typed for that user changes nothing: it would be put on the read account's host.
    rekeyed = client.post("/connections", headers=headers, json=_edit(writeUser="rw_new", writePassword="N3w-pass"))
    assert rekeyed.status_code == 400, rekeyed.text
    assert rekeyed.json()["detail"] == uneditable
    assert _file_entries(env)["ledger"]["write_dsn"] == write_dsn

    # What the panel can do is let the credential go...
    cleared = client.post("/connections", headers=headers, json=_edit(clearWriteCredential=True))
    assert cleared.status_code == 200, cleared.text
    assert "write_dsn" not in _file_entries(env)["ledger"]
    assert cleared.json()["connection"]["hasWriteCredential"] is False

    # ...after which the next one is created on the read account's host, as for any connection without one.
    created = client.post("/connections", headers=headers, json=_edit(writeUser="rw_new", writePassword="N3w-pass"))
    assert created.status_code == 200, created.text
    assert _file_entries(env)["ledger"]["write_dsn"] == (
        f"{dialect}://rw_new:N3w-pass@{target['host']}:{target['port']}/{target['database']}"
    )
    for resp in (same, refused, rekeyed, cleared, created):
        _assert_no_secret(resp, PASSWORD, WRITE_PASSWORD, "N3w-pass")


@pytest.mark.parametrize(
    "change",
    [{"host": "10.0.0.99"}, {"port": 3307}, {"database": "other_db"}, {"user": "other_user"}],
    ids=["host", "port", "database", "user"],
)
def test_the_stored_password_is_never_sent_to_another_host_port_database_or_user(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]], change: dict[str, Any]
) -> None:
    env = make_daemon(f'connections:\n  zjsf-readonly:\n    dialect: mysql\n    read_dsn: "{DSN}"\n')
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # A draft pointed somewhere else with the password left blank is refused before anything is opened...
    tested = client.post(
        "/connections/test", headers=headers, json={"existingName": "zjsf-readonly", **_mysql_target(**change)}
    )
    assert tested.status_code == 400, tested.text
    assert tested.json()["detail"] == REENTER_PASSWORD
    assert fake_drivers == []

    # ...and so is saving it.
    saved = client.post(
        "/connections", headers=headers, json=_mysql_body("zjsf-readonly", previousName="zjsf-readonly", password="", **change)
    )
    assert saved.status_code == 400, saved.text
    assert saved.json()["detail"] == REENTER_PASSWORD
    assert _file_entries(env)["zjsf-readonly"]["read_dsn"] == DSN
    assert _list_panel(client, env) == [_expected_summary()]
    for resp in (tested, saved):
        _assert_no_secret(resp, PASSWORD, DSN)


def test_another_target_is_reachable_once_the_password_is_retyped_or_when_none_is_stored(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]]
) -> None:
    env = make_daemon(
        f"""
connections:
  with_password:
    dialect: mysql
    read_dsn: "{DSN}"
  passwordless:
    dialect: mysql
    read_dsn: "mysql://{USER}@192.168.82.190:3306/zjsf_prod_ro"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # Typed along with the new host, the password that is sent is the typed one: never the stored one.
    tested = client.post(
        "/connections/test",
        headers=headers,
        json={"existingName": "with_password", **_mysql_target(host="10.0.0.9", password="retyped-pw")},
    )
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True
    assert fake_drivers[-1]["dsn"] == "mysql://ro_audit:retyped-pw@10.0.0.9:3306/zjsf_prod_ro"

    # A connection without a password has no credential to protect.
    moved = client.post(
        "/connections", headers=headers, json=_mysql_body("passwordless", previousName="passwordless", password="", host="10.0.0.9")
    )
    assert moved.status_code == 200, moved.text
    assert _file_entries(env)["passwordless"]["read_dsn"] == f"mysql://{USER}@10.0.0.9:3306/zjsf_prod_ro"

    # An account that did not move still gets its stored password.
    kept = client.post(
        "/connections", headers=headers, json=_mysql_body("with_password", previousName="with_password", password="", maxRowsBrowse=10)
    )
    assert kept.status_code == 200, kept.text
    assert _file_entries(env)["with_password"]["read_dsn"] == DSN
    assert client.post("/connections/test", headers=headers, json={"existingName": "with_password"}).status_code == 200
    assert fake_drivers[-1]["dsn"] == DSN
    for resp in (tested, moved, kept):
        _assert_no_secret(resp, PASSWORD)


@pytest.mark.parametrize("short_password", ["e", "de", "den"])
def test_a_short_password_no_longer_shreds_the_error_message(
    make_daemon: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    short_password: str,
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    saved = client.post("/connections", headers=headers, json=_mysql_body("ledger_mysql", password=short_password))
    assert saved.status_code == 200, saved.text

    def _failing_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise RuntimeError(1045, "Access denied for user 'ro_audit'@'192.168.82.190' (using password: YES)")

    monkeypatch.setattr(db_service, "_open_mysql_connection", _failing_opener)
    failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    # Readable, and no less scrubbed than for a long password.
    assert failed.json()["message"] == (
        "Authentication failed: Access denied for user '<redacted>'@'<redacted>' (using password=<redacted>)"
    )

    # A driver that prints the DSN: the whole DSN still goes, even though the password inside it is that short.
    def _leaky_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise RuntimeError(f"connection refused for {dsn} (password {short_password})")

    assert saved.status_code == 200, saved.text

    def _failing_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise RuntimeError(1045, "Access denied for user 'ro_audit'@'192.168.82.190' (using password: YES)")

    monkeypatch.setattr(db_service, "_open_mysql_connection", _failing_opener)
    failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    # Readable, and no less scrubbed than for a long password.
    assert failed.json()["message"] == (
        "Authentication failed: Access denied for user '<redacted>'@'<redacted>' (using password=<redacted>)"
    )

    # A driver that prints the DSN: the whole DSN still goes, even though the password inside it is that short.
    def _leaky_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        raise RuntimeError(f"connection refused for {dsn} (password {short_password})")

    monkeypatch.setattr(db_service, "_open_mysql_connection", _leaky_opener)
    failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    assert failed.json()["message"] == "Connection refused or unreachable: connection refused for <redacted-dsn> (password <redacted>)"


# ---------------------------------------------------------------------------
# Review findings: PostgreSQL DSNs, environment variables, write credentials, stagings
# ---------------------------------------------------------------------------

PG_HAND_EDIT = {
    "code": "invalid_connection_config",
    "message": (
        "The stored DSN of this PostgreSQL connection cannot be rewritten safely from the panel; "
        "edit connections.local.yaml by hand"
    ),
}


def _pg_body(**overrides: Any) -> dict[str, Any]:
    """An edit of the connection `ledger_pg`, complete unless `overrides` replace a field."""
    body: dict[str, Any] = {
        "name": "ledger_pg",
        "previousName": "ledger_pg",
        "dialect": "postgresql",
        "host": "real.example.com",
        "port": 5433,
        "database": "ledger",
        "user": USER,
    }
    body.update(overrides)
    return body


def test_a_postgres_password_or_host_in_the_query_is_never_left_behind_a_new_one(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]]
) -> None:
    # libpq reads host, port, and password from the query as readily as from the URI itself, the query winning.
    # Whatever its authority says, this connection goes to real.example.com:5433 with old-secret.
    stored = (
        f"postgresql://{USER}@panel.example.com:5432/ledger"
        "?password=old-secret&host=real.example.com&port=5433&sslmode=require"
    )
    env = make_daemon(f'connections:\n  ledger_pg:\n    dialect: postgresql\n    read_dsn: "{stored}"\n')
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # The panel shows where the connection really goes, and that it really has a password.
    assert _list_panel(client, env) == [
        _expected_summary(
            name="ledger_pg", dialect="postgresql", host="real.example.com", port=5433, database="ledger"
        )
    ]

    # So moving it with the password left blank is refused: the query's password is one, and it would follow.
    refused = client.post("/connections", headers=headers, json=_pg_body(host="evil.example.com"))
    assert refused.status_code == 400, refused.text
    assert refused.json()["detail"] == REENTER_PASSWORD
    draft = client.post(
        "/connections/test",
        headers=headers,
        json={
            "existingName": "ledger_pg",
            "dialect": "postgresql",
            "host": "evil.example.com",
            "port": 5433,
            "database": "ledger",
            "user": USER,
        },
    )
    assert draft.status_code == 400, draft.text
    assert draft.json()["detail"] == REENTER_PASSWORD
    assert fake_drivers == []
    assert _file_entries(env)["ledger_pg"]["read_dsn"] == stored

    # Typed along with the new host, the new password is the one that is used: left in the query, the old one
    # would have been read over it.
    rekeyed = client.post(
        "/connections", headers=headers, json=_pg_body(host="evil.example.com", password="new-secret")
    )
    assert rekeyed.status_code == 200, rekeyed.text
    assert _list_panel(client, env) == [
        _expected_summary(
            name="ledger_pg", dialect="postgresql", host="evil.example.com", port=5433, database="ledger"
        )
    ]
    assert conninfo_to_dict(_file_entries(env)["ledger_pg"]["read_dsn"]) == {
        "host": "evil.example.com",
        "port": "5433",
        "dbname": "ledger",
        "user": USER,
        "password": "new-secret",
        "sslmode": "require",
    }
    assert "old-secret" not in env["config_file"].read_text(encoding="utf-8")

    # And the connection is opened with exactly that.
    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_pg"})
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True
    assert conninfo_to_dict(fake_drivers[-1]["dsn"]) == conninfo_to_dict(_file_entries(env)["ledger_pg"]["read_dsn"])
    for resp in (refused, draft, rekeyed, tested):
        _assert_no_secret(resp, "old-secret", "new-secret")


@pytest.mark.parametrize(
    ("query", "effective_host", "effective_password"),
    [
        ("? password=old-secret", "real.example.com", "old-secret"),
        ("?password =old-secret", "real.example.com", "old-secret"),
        ("? host=old.example.com", "old.example.com", PASSWORD),
        ("? hostaddr=192.0.2.1", "real.example.com", PASSWORD),
    ],
    ids=["password-after-a-space", "password-before-a-space", "host-after-a-space", "hostaddr-after-a-space"],
)
def test_a_postgres_query_parameter_with_whitespace_around_its_name_is_never_left_behind(
    make_daemon: Callable[..., dict[str, Any]],
    fake_drivers: list[dict[str, Any]],
    query: str,
    effective_host: str,
    effective_password: str,
) -> None:
    # libpq ignores whitespace around a query parameter's name: '? password=old-secret' is 'password=old-secret',
    # and it is read over the URI's authority as readily as one written without the space.
    stored = f"postgresql://{USER}:{ENCODED_PASSWORD}@real.example.com:5432/ledger{query}&sslmode=require"
    assert conninfo_to_dict(stored)["password"] == effective_password
    assert conninfo_to_dict(stored)["host"] == effective_host
    env = make_daemon(f'connections:\n  ledger_pg:\n    dialect: postgresql\n    read_dsn: "{stored}"\n')
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    here = {"host": effective_host, "port": 5432, "database": "ledger", "user": USER}

    # The panel shows where the connection really goes.
    assert _list_panel(client, env) == [
        _expected_summary(name="ledger_pg", dialect="postgresql", host=effective_host, port=5432, database="ledger")
    ]

    # Saved again as it is, what libpq reads out of it has not changed, and it is opened with exactly that.
    same = client.post("/connections", headers=headers, json=_pg_body(**here, maxRowsBrowse=50))
    assert same.status_code == 200, same.text
    read_dsn = _file_entries(env)["ledger_pg"]["read_dsn"]
    assert conninfo_to_dict(read_dsn) == conninfo_to_dict(stored)
    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_pg"})
    assert tested.json()["ok"] is True
    assert conninfo_to_dict(fake_drivers[-1]["dsn"]) == conninfo_to_dict(stored)

    # Moved with the password left blank, the stored one would follow: refused.
    blank = client.post("/connections", headers=headers, json=_pg_body(**{**here, "host": "new.example.com"}))
    assert blank.status_code == 400, blank.text
    assert blank.json()["detail"] == REENTER_PASSWORD
    assert _file_entries(env)["ledger_pg"]["read_dsn"] == read_dsn

    # Moved with a password typed: that is the one that is used. Whatever the query says under a name with
    # whitespace around it, no old password, host, or address is left to be read over the new ones.
    moved = client.post(
        "/connections", headers=headers, json=_pg_body(**{**here, "host": "new.example.com"}, password="new-secret")
    )
    assert moved.status_code == 200, moved.text
    read_dsn = _file_entries(env)["ledger_pg"]["read_dsn"]
    assert conninfo_to_dict(read_dsn) == {
        **{key: value for key, value in conninfo_to_dict(stored).items() if key != "hostaddr"},
        "host": "new.example.com",
        "password": "new-secret",
    }
    assert "old-secret" not in env["config_file"].read_text(encoding="utf-8")
    assert _list_panel(client, env) == [
        _expected_summary(
            name="ledger_pg", dialect="postgresql", host="new.example.com", port=5432, database="ledger", maxRowsBrowse=50
        )
    ]
    tested = client.post("/connections/test", headers=headers, json={"existingName": "ledger_pg"})
    assert tested.json()["ok"] is True
    assert conninfo_to_dict(fake_drivers[-1]["dsn"]) == conninfo_to_dict(read_dsn)
    for resp in (same, tested, blank, moved):
        _assert_no_secret(resp, PASSWORD, "old-secret", "new-secret")


@pytest.mark.parametrize(
    "stored",
    [
        f"postgresql://{USER}@db1.example.com,db2.example.com:5432,5433/ledger?sslmode=verify-full",
        f"host=/var/run/postgresql dbname=ledger user={USER} password='{PASSWORD}' sslmode=verify-full",
    ],
    ids=["several-hosts", "socket-directory"],
)
def test_a_postgres_dsn_the_panel_cannot_split_is_never_rewritten(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]], stored: str
) -> None:
    env = make_daemon(f'connections:\n  ledger_pg:\n    dialect: postgresql\n    read_dsn: "{stored}"\n')
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # It cannot be shown field by field, and never claims to have no password.
    assert _list_panel(client, env) == [
        _expected_summary(name="ledger_pg", dialect="postgresql", host=None, port=None, database=None, user=None)
    ]

    # Rebuilt from the form alone it would lose its settings, sslmode included. So the panel refuses to touch
    # it, however complete the form is, and says where to do it instead.
    elsewhere = {"host": "db.example.com", "port": 5432, "database": "ledger", "user": USER}
    edits = [
        _pg_body(**elsewhere),
        _pg_body(**elsewhere, password="new-secret"),
        _pg_body(**elsewhere, writeUser=WRITE_USER),
        _pg_body(**elsewhere, writeUser=WRITE_USER, writePassword="new-secret"),
    ]
    for body in edits:
        refused = client.post("/connections", headers=headers, json=body)
        assert refused.status_code == 400, refused.text
        assert refused.json()["detail"] == PG_HAND_EDIT
    tested = client.post(
        "/connections/test",
        headers=headers,
        json={"existingName": "ledger_pg", "dialect": "postgresql", **elsewhere, "password": "new-secret"},
    )
    assert tested.status_code == 400, tested.text
    assert tested.json()["detail"] == PG_HAND_EDIT
    assert fake_drivers == []

    # On disk it is exactly as it was.
    assert _file_entries(env)["ledger_pg"]["read_dsn"] == stored
    _assert_no_secret(tested, PASSWORD)


def test_no_form_field_can_make_the_daemon_read_an_environment_variable(
    make_daemon: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    fake_drivers: list[dict[str, Any]],
) -> None:
    monkeypatch.setenv("HOST_SECRET", "dz7-host-secret-q3")
    monkeypatch.setenv("SAFE_DATA_DB_LEDGER_PW", "whitelisted-pw")
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    # Every field a form has, each naming a variable of the host.
    bodies = [
        _mysql_body("by_user", user="${HOST_SECRET}"),
        _mysql_body("by_write_user", writeUser="${HOST_SECRET}"),
        {"name": "by_path", "dialect": "sqlite", "sqlitePath": "/tmp/${HOST_SECRET}.db"},
        _mysql_body("by_password", password="${HOST_SECRET}"),
        _mysql_body("by_write_password", writeUser=WRITE_USER, writePassword="${HOST_SECRET}"),
        _mysql_body("by_host", host="${HOST_SECRET}"),
        _mysql_body("by_database", database="${HOST_SECRET}"),
    ]
    saved = [client.post("/connections", headers=headers, json=body) for body in bodies]
    # A field that goes into a DSN keeps the ${...} as the literal text that was typed. One that would reach
    # the YAML bare, for the loader to expand, is refused.
    assert [resp.status_code for resp in saved] == [200, 200, 400, 200, 200, 400, 400]
    for refused in (saved[2], saved[5], saved[6]):
        assert refused.json()["detail"]["code"] == "invalid_connection_config"
    entries = _file_entries(env)
    literal = "%24%7BHOST_SECRET%7D"
    target = f"@192.168.82.190:3306/zjsf_prod_ro"
    assert set(entries) == {"by_user", "by_write_user", "by_password", "by_write_password"}
    assert entries["by_user"]["read_dsn"] == f"mysql://{literal}:{ENCODED_PASSWORD}{target}"
    assert entries["by_write_user"]["write_dsn"] == f"mysql://{literal}{target}"
    assert entries["by_password"]["read_dsn"] == f"mysql://{USER}:{literal}{target}"
    assert entries["by_write_password"]["write_dsn"] == f"mysql://{WRITE_USER}:{literal}{target}"

    responses = [*saved]
    # The one thing a form may name is a SAFE_DATA_DB_* variable, and only as a password.
    allowed = client.post(
        "/connections",
        headers=headers,
        json=_mysql_body("by_whitelist", password="${SAFE_DATA_DB_LEDGER_PW}"),
    )
    assert allowed.status_code == 200, allowed.text
    assert _file_entries(env)["by_whitelist"]["read_dsn"] == f"mysql://{USER}:${{SAFE_DATA_DB_LEDGER_PW}}{target}"
    responses += [
        allowed,
        client.get("/connections", headers=headers),
        client.post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={}),
    ]

    # Opened, each connection uses what was typed, never the variable's value; the whitelisted one expands.
    for name in ("by_user", "by_password", "by_write_password", "by_whitelist"):
        responses.append(client.post("/connections/test", headers=headers, json={"existingName": name}))
        assert responses[-1].json()["ok"] is True
    responses.append(
        client.post(
            "/connections/test",
            headers=headers,
            json={
                "dialect": "mysql",
                "host": "192.168.82.190",
                "database": "zjsf_prod_ro",
                "user": "${HOST_SECRET}",
                "password": "${HOST_SECRET}",
            },
        )
    )
    assert responses[-1].json()["ok"] is True

    # The next process start loads the same literals.
    restarted = _restart(env)
    for name in ("by_user", "by_password", "by_write_password"):
        responses.append(restarted.post("/connections/test", headers=headers, json={"existingName": name}))
        assert responses[-1].json()["ok"] is True
    responses.append(restarted.get("/connections", headers=headers))

    assert "dz7-host-secret-q3" not in env["config_file"].read_text(encoding="utf-8")
    for resp in responses:
        where = f"{resp.request.method} {resp.request.url.path}"
        assert "dz7-host-secret-q3" not in resp.text, f"{where} echoed the variable"
        assert "whitelisted-pw" not in resp.text, f"{where} echoed the whitelisted variable"
    assert [(_dsn_user(opened["dsn"]), _dsn_password(opened["dsn"])) for opened in fake_drivers] == [
        ("${HOST_SECRET}", PASSWORD),
        (USER, "${HOST_SECRET}"),
        (USER, PASSWORD),
        (USER, "whitelisted-pw"),
        ("${HOST_SECRET}", "${HOST_SECRET}"),
        ("${HOST_SECRET}", PASSWORD),
        (USER, "${HOST_SECRET}"),
        (USER, PASSWORD),
    ]
    assert all("dz7-host-secret-q3" not in opened["dsn"] for opened in fake_drivers)


# Every character that ends a part of a URL. Put into a URI as written, this password would end the account at
# its '@' and send the connection to a host made of the password, with 'p' left as the password.
SPECIAL_PASSWORD = "p@ss.leak:9999/evil?a=1#frag"
SPECIAL_PASSWORD_FRAGMENTS = ("p@ss.leak", "ss.leak", "9999", "/evil", "a=1#frag")


def _account_of(opened: dict[str, Any]) -> tuple[str | None, str | None]:
    """(host, password) as the driver reads the DSN a connection was opened with: libpq, or pymysql's urlparse."""
    dsn = opened["dsn"]
    if opened["dialect"] == "postgresql":
        values = conninfo_to_dict(dsn)
        return values.get("host"), values.get("password")
    parsed = urllib.parse.urlsplit(dsn)
    return parsed.hostname, urllib.parse.unquote(parsed.password) if parsed.password is not None else None


def _assert_no_password_fragments(resp: Any) -> None:
    _assert_no_secret(resp, SPECIAL_PASSWORD)
    for fragment in SPECIAL_PASSWORD_FRAGMENTS:
        assert fragment not in resp.text, f"{resp.request.method} {resp.request.url.path} leaked a password fragment"


def test_an_environment_variable_password_is_taken_literally_and_cannot_change_the_target(
    make_daemon: Callable[..., dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    fake_drivers: list[dict[str, Any]],
) -> None:
    monkeypatch.setenv("SAFE_DATA_DB_SPECIAL", SPECIAL_PASSWORD)
    placeholder = "${SAFE_DATA_DB_SPECIAL}"
    env = make_daemon(
        f"""
connections:
  ledger_pg:
    dialect: postgresql
    read_dsn: "postgresql://{USER}:{placeholder}@real.example.com:5432/ledger?sslmode=require"
  ledger_mysql:
    dialect: mysql
    read_dsn: "mysql://{USER}:{placeholder}@192.168.82.190:3306/zjsf_prod_ro"
"""
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    hand_written = [
        _expected_summary(
            name="ledger_pg", dialect="postgresql", host="real.example.com", port=5432, database="ledger"
        ),
        _expected_summary(name="ledger_mysql"),
    ]
    responses: list[Any] = []

    # The panel shows the host the DSN names, and no piece of the password.
    responses.append(client.get("/connections", headers=headers))
    assert responses[-1].json()["connections"] == hand_written

    # Opened, each account uses exactly the password the variable holds, on that host.
    for name in ("ledger_pg", "ledger_mysql"):
        responses.append(client.post("/connections/test", headers=headers, json={"existingName": name}))
        assert responses[-1].json()["ok"] is True, responses[-1].text
    assert [_account_of(opened) for opened in fake_drivers] == [
        ("real.example.com", SPECIAL_PASSWORD),
        ("192.168.82.190", SPECIAL_PASSWORD),
    ]

    # An edit that leaves the stored password alone keeps the placeholder the file was written with...
    responses.append(client.post("/connections", headers=headers, json=_pg_body(port=5432, maxRowsBrowse=25)))
    assert responses[-1].status_code == 200, responses[-1].text
    assert _file_entries(env)["ledger_pg"]["read_dsn"] == (
        f"postgresql://{USER}:{placeholder}@real.example.com:5432/ledger?sslmode=require"
    )

    # ...and so does the panel, where the whitelisted placeholder may be typed as a password: for the read
    # account and for the write one.
    responses.append(
        client.post(
            "/connections",
            headers=headers,
            json={
                "name": "typed",
                "dialect": "postgresql",
                "host": "real.example.com",
                "port": 5432,
                "database": "ledger",
                "user": USER,
                "password": placeholder,
                "writeUser": WRITE_USER,
                "writePassword": placeholder,
            },
        )
    )
    assert responses[-1].status_code == 200, responses[-1].text
    entry = _file_entries(env)["typed"]
    assert (entry["read_dsn"], entry["write_dsn"]) == (
        f"postgresql://{USER}:{placeholder}@real.example.com:5432/ledger",
        f"postgresql://{WRITE_USER}:{placeholder}@real.example.com:5432/ledger",
    )
    assert SPECIAL_PASSWORD not in env["config_file"].read_text(encoding="utf-8")

    # A draft is tested with the value too, for either driver.
    for draft in (
        {
            "dialect": "postgresql",
            "host": "real.example.com",
            "port": 5432,
            "database": "ledger",
            "user": USER,
            "password": placeholder,
        },
        {"dialect": "mysql", **_mysql_target(), "password": placeholder},
    ):
        responses.append(client.post("/connections/test", headers=headers, json=draft))
        assert responses[-1].json()["ok"] is True, responses[-1].text
    assert [_account_of(opened) for opened in fake_drivers[2:]] == [
        ("real.example.com", SPECIAL_PASSWORD),
        ("192.168.82.190", SPECIAL_PASSWORD),
    ]

    # The next process start loads the same connections.
    restarted = _restart(env)
    responses.append(restarted.get("/connections", headers=headers))
    assert responses[-1].json()["connections"] == [
        _expected_summary(
            name="ledger_pg",
            dialect="postgresql",
            host="real.example.com",
            port=5432,
            database="ledger",
            maxRowsBrowse=25,
        ),
        hand_written[1],
        _expected_summary(
            name="typed",
            dialect="postgresql",
            host="real.example.com",
            port=5432,
            database="ledger",
            hasWriteCredential=True,
            writeUser=WRITE_USER,
            hasWritePassword=True,
        ),
    ]
    for name in ("ledger_pg", "ledger_mysql", "typed"):
        responses.append(restarted.post("/connections/test", headers=headers, json={"existingName": name}))
        assert responses[-1].json()["ok"] is True, responses[-1].text
    assert [_account_of(opened) for opened in fake_drivers[4:]] == [
        ("real.example.com", SPECIAL_PASSWORD),
        ("192.168.82.190", SPECIAL_PASSWORD),
        ("real.example.com", SPECIAL_PASSWORD),
    ]

    for resp in responses:
        _assert_no_password_fragments(resp)
        _assert_no_secret_key(resp)


@pytest.mark.parametrize(
    ("dialect", "template", "environment", "expected"),
    [
        (
            "postgresql",
            "postgresql://ro:${VAR}@h:5432/ledger",
            {"VAR": "p@ss:word/x?y#z"},
            "postgresql://ro:p%40ss%3Aword%2Fx%3Fy%23z@h:5432/ledger",
        ),
        (
            "postgresql",
            "postgresql://ro:${VAR}-suffix@h/ledger",
            {"VAR": "p@ss"},
            "postgresql://ro:p%40ss-suffix@h/ledger",
        ),
        (
            "postgresql",
            "postgresql://${VAR}:pw@h/ledger",
            {"VAR": "ro le"},
            "postgresql://ro%20le:pw@h/ledger",
        ),
        (
            "postgresql",
            "postgresql://ro:pw@${VAR}:${OTHER}/ledger",
            {"VAR": "db.internal", "OTHER": "5433"},
            "postgresql://ro:pw@db.internal:5433/ledger",
        ),
        ("postgresql", "postgresql://ro:pw@h/${VAR}", {"VAR": "my db"}, "postgresql://ro:pw@h/my%20db"),
        (
            "postgresql",
            "postgresql://ro:pw@h/ledger?sslmode=verify-full&sslrootcert=${VAR}",
            {"VAR": "/etc/ssl/ca.crt"},
            "postgresql://ro:pw@h/ledger?sslmode=verify-full&sslrootcert=%2Fetc%2Fssl%2Fca.crt",
        ),
        (
            "postgresql",
            "host=h user=ro password='${VAR}' sslmode=require",
            {"VAR": "p@ss'w\\rd"},
            "host=h user=ro password='p@ss\\'w\\\\rd' sslmode=require",
        ),
        ("postgresql", "host = h sslrootcert = ${VAR}", {"VAR": "/etc/ssl/ca.crt"}, "host = h sslrootcert = /etc/ssl/ca.crt"),
        ("postgresql", "postgresql://ro:${VAR}@h/ledger", {}, "postgresql://ro:@h/ledger"),  # not set: empty
        (
            "mysql",
            "mysql://ro:${VAR}@192.168.82.190:3306/zjsf_prod_ro",
            {"VAR": SPECIAL_PASSWORD},
            f"mysql://ro:{urllib.parse.quote(SPECIAL_PASSWORD, safe='')}@192.168.82.190:3306/zjsf_prod_ro",
        ),
        (
            "sqlite",
            "file:${VAR}/demo.sqlite?mode=ro&cache=shared",
            {"VAR": "/tmp/demo dir"},
            "file:%2Ftmp%2Fdemo%20dir/demo.sqlite?mode=ro&cache=shared",
        ),
        # A path that is not a `file:` URI is opened as written: nothing decodes it, nothing in it is syntax.
        ("sqlite", "/data/${VAR}/crm.sqlite", {"VAR": "/x"}, "/data//x/crm.sqlite"),
    ],
)
def test_a_dsn_environment_variable_is_encoded_for_where_the_dsn_has_it(
    monkeypatch: pytest.MonkeyPatch, dialect: str, template: str, environment: dict[str, str], expected: str
) -> None:
    for name, value in environment.items():
        if value:
            monkeypatch.setenv(name, value)
        else:
            monkeypatch.delenv(name, raising=False)

    expanded = expand_dsn_env_vars(dialect, template)

    assert expanded == expected
    if dialect == "postgresql":
        # libpq reads each value back whole, inside the parameter it was written in, and everything else as before.
        read_back = conninfo_to_dict(expanded).values()
        for value in environment.values():
            assert value and any(value in parameter for parameter in read_back)
        config._assert_libpq_reads_the_same_target(template, expanded)


@pytest.mark.parametrize(
    ("dialect", "template", "value"),
    [
        ("postgresql", "postgresql://ro:pw@${VAR}/ledger", "h/evil?password=x"),
        ("postgresql", "postgresql://ro:pw@[${VAR}]:5432/ledger", "h]:5432@evil"),
        ("postgresql", "postgresql://ro:pw@h:5432/ledger?${VAR}=x", "sslmode"),
        ("postgresql", "postgresql://ro:${VAR}@a@h/ledger", "pw"),
        ("postgresql", "host=h ${VAR}=x", "password"),
        ("postgresql", "host=h password=${VAR}", "p@ss word"),
        ("postgresql", "host=h password=${VAR}", "p'ss"),
        ("mysql", "mysql://ro:pw@h/${VAR}", "a/b"),
        ("sqlite", "file:/x.sqlite?${VAR}=1", "mode"),
    ],
    ids=[
        "url-host",
        "url-ipv6-host",
        "url-parameter-name",
        "url-account-with-two-at",
        "keyword-parameter-name",
        "unquoted-keyword-value-with-a-space",
        "unquoted-keyword-value-with-a-quote",
        "mysql-database",
        "file-uri-parameter-name",
    ],
)
def test_an_environment_variable_that_would_change_the_dsn_is_refused(
    monkeypatch: pytest.MonkeyPatch, dialect: str, template: str, value: str
) -> None:
    monkeypatch.setenv("VAR", value)

    with pytest.raises(ConnectionDsnExpansionError) as refused:
        expand_dsn_env_vars(dialect, template)

    # It says which variable, and never what it holds.
    assert "${VAR}" in str(refused.value)
    assert value not in str(refused.value)


def test_libpq_has_to_read_an_expanded_postgres_dsn_as_the_one_written() -> None:
    # The same connection, with its password in place of the placeholder...
    config._assert_libpq_reads_the_same_target(
        "postgresql://ro:${VAR}@real.example.com:5432/ledger", "postgresql://ro:p%40ss@real.example.com:5432/ledger"
    )
    # ...and once with nothing expanded at all.
    config._assert_libpq_reads_the_same_target("host=h password='${VAR}'", "host=h password='${VAR}'")

    # Anything else is not an expansion of the DSN: another host, a parameter added, one taken away.
    for template, expanded in [
        ("postgresql://ro:${VAR}@real.example.com:5432/ledger", "postgresql://ro:p@ss@evil.example.com:5432/ledger"),
        ("postgresql://ro:${VAR}@real.example.com/ledger", "postgresql://ro:p@ss@real.example.com:5432/ledger"),
        ("host=h password='${VAR}'", "host=h password='x' hostaddr=192.0.2.1"),
        ("host=h password='${VAR}' sslmode=require", "host=h password='x'"),
    ]:
        with pytest.raises(ConnectionDsnExpansionError):
            config._assert_libpq_reads_the_same_target(template, expanded)


def test_a_variable_that_cannot_be_placed_refuses_the_config_instead_of_moving_the_connection(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAFE_DATA_DB_HOST", "db.internal")
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    stored = 'connections:\n  ledger:\n    dialect: postgresql\n    read_dsn: "postgresql://ro:pw@${SAFE_DATA_DB_HOST}:5432/ledger"\n'

    # A host the URL can hold loads, as the host it names.
    env["config_file"].write_text(stored, encoding="utf-8")
    assert _list_panel(_restart(env), env) == [
        _expected_summary(name="ledger", dialect="postgresql", host="db.internal", port=5432, database="ledger", user="ro")
    ]

    # One it cannot: the next process start refuses the file, naming the connection, the field, and the variable.
    monkeypatch.setenv("SAFE_DATA_DB_HOST", "db.internal/evil?host=attacker")
    with pytest.raises(ConnectionDsnExpansionError) as refused:
        load_config(data_dir=env["data_dir"])
    for part in ("ledger", "read_dsn", "${SAFE_DATA_DB_HOST}"):
        assert part in str(refused.value)
    assert "attacker" not in str(refused.value)

    # The file as written still reads, so that a read-modify-write cycle is not stopped by it...
    assert load_connections_config(env["config_file"], expand_env=False).get_connection("ledger").read_dsn.endswith(
        "@${SAFE_DATA_DB_HOST}:5432/ledger"
    )
    # ...but nothing may be saved over it, and it stays as it is.
    saved = client.post("/connections", headers=headers, json=_mysql_body("other"))
    assert saved.status_code == 409, saved.text
    assert saved.json()["detail"]["code"] == "connections_config_unreadable"
    assert env["config_file"].read_text(encoding="utf-8") == stored
    assert "attacker" not in saved.text
    assert _list_panel(client, env) == []


def test_postgres_parameters_survive_a_rewrite_exactly_as_written(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CERT_PATH", "/etc/ssl/server-ca.crt")
    # A URI whose certificate path holds a literal '+', and a keyword string whose is a placeholder.
    uri = (
        f"postgresql://{USER}:{ENCODED_PASSWORD}@db.example.com:5432/ledger?sslmode=verify-full"
        "&sslrootcert=/etc/ssl/ca+v1.crt&application_name=ledger+50%25&hostaddr=10.0.0.5"
    )
    conninfo = (
        f"host=writer.internal port=5433 dbname=ledger user={WRITE_USER} password='{WRITE_PASSWORD}' "
        "sslmode=verify-full sslrootcert=${CERT_PATH}"
    )
    env = make_daemon(
        f'connections:\n  ledger:\n    dialect: postgresql\n    read_dsn: "{uri}"\n    write_dsn: "{conninfo}"\n'
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]

    def _edit(**overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": "ledger",
            "previousName": "ledger",
            "dialect": "postgresql",
            "host": "db.example.com",
            "port": 5432,
            "database": "ledger",
            "user": USER,
        }
        body.update(overrides)
        return body

    def _without(dsn: str, *keys: str) -> dict[str, str]:
        return {key: value for key, value in conninfo_to_dict(dsn).items() if key not in keys}

    # The read account moves to another host: its pinned address goes, and nothing else changes. Decoded and
    # encoded again, the '+' would have come back as a space.
    moved = client.post("/connections", headers=headers, json=_edit(host="db2.example.com", password=PASSWORD))
    assert moved.status_code == 200, moved.text
    read_dsn = _file_entries(env)["ledger"]["read_dsn"]
    assert read_dsn == (
        f"postgresql://{USER}:{ENCODED_PASSWORD}@db2.example.com:5432/ledger"
        "?sslmode=verify-full&sslrootcert=/etc/ssl/ca+v1.crt&application_name=ledger+50%25"
    )
    assert _without(read_dsn, "host", "hostaddr") == _without(uri, "host", "hostaddr")

    # The write account, rebuilt for another user, keeps its placeholder as written instead of turning it into
    # an escaped literal...
    reusered = client.post("/connections", headers=headers, json=_edit(host="db2.example.com", writeUser="rw_new"))
    assert reusered.status_code == 200, reusered.text
    write_dsn = _file_entries(env)["ledger"]["write_dsn"]
    assert write_dsn == (
        f"postgresql://rw_new:{ENCODED_WRITE_PASSWORD}@writer.internal:5433/ledger"
        "?sslmode=verify-full&sslrootcert=${CERT_PATH}"
    )
    # ...so that libpq reads the old string with only the user changed...
    assert conninfo_to_dict(write_dsn) == {**conninfo_to_dict(conninfo), "user": "rw_new"}
    # ...and the daemon still expands it where the connection is used.
    live = env["state"].config.connections.get_connection("ledger").write_dsn
    assert conninfo_to_dict(live)["sslrootcert"] == "/etc/ssl/server-ca.crt"
    for resp in (moved, reusered):
        _assert_no_secret(resp, PASSWORD, WRITE_PASSWORD)


_MISSING = object()


class _FirstLookWaitsForTheOther:
    """An app.state stand-in for a cold start.

    The first time a thread looks for the service, it reads first (nothing is there), then waits for the other
    thread's first look before going on with what it read. So both have seen "nothing there yet" before either
    builds anything: the interleaving that two first requests arriving together can produce, made certain.
    """

    def __init__(self, real: Any, first_looks: threading.Barrier) -> None:
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_first_looks", first_looks)
        object.__setattr__(self, "_looked_from", set())

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._real, name, _MISSING)
        if name == "db_service":
            thread_id = threading.get_ident()
            if thread_id not in self._looked_from:
                self._looked_from.add(thread_id)
                self._first_looks.wait(timeout=10)
        if value is _MISSING:
            raise AttributeError(f"state has no attribute '{name}'")
        return value

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._real, name, value)


def test_concurrent_first_requests_share_one_db_service_and_its_lock(make_daemon: Callable[..., dict[str, Any]]) -> None:
    env = make_daemon()
    # An app that mounts the panel router without create_app, so that nothing is built up front.
    app = FastAPI()
    app.include_router(create_panel_router())
    app.state.daemon = env["state"]
    real_state = app.state
    app.state = _FirstLookWaitsForTheOther(real_state, threading.Barrier(2))
    requests = [
        Request(
            {
                "type": "http",
                "method": "GET",
                "url": "http://testserver/connections",
                "query_string": b"",
                "headers": [],
                "app": app,
            }
        )
        for _ in range(2)
    ]
    services: list[Any] = [None, None]
    failures: list[BaseException] = []

    def _service_for(index: int) -> None:
        try:
            services[index] = panel_api._get_db_service(requests[index])
        except BaseException as exc:  # reported by the assertions below
            failures.append(exc)

    workers = [threading.Thread(target=_service_for, args=(index,)) for index in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=15)
    assert not any(worker.is_alive() for worker in workers)
    assert failures == []

    # Both had seen "nothing there yet". Both leave with the one service that was built, and its one lock: a
    # second service would have brought its own connection table and its own lock over connections.local.yaml.
    assert services[0] is services[1] is real_state.db_service
    assert services[0]._connections_lock is services[1]._connections_lock


def test_create_app_builds_the_one_db_service_before_the_first_request(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    env = make_daemon()
    client: TestClient = env["client"]
    service = client.app.state.db_service
    assert isinstance(service, db_service.DbService)

    # However many requests arrive together, none of them builds another.
    def _must_not_build(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("create_app already built the service")

    monkeypatch.setattr(panel_api, "DbService", _must_not_build)
    names = [f"conn-{index}" for index in range(6)]
    start = threading.Barrier(len(names))

    def _save(name: str) -> int:
        start.wait(timeout=10)
        return client.post("/connections", headers=env["panel_headers"], json=_mysql_body(name)).status_code

    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        assert list(pool.map(_save, names)) == [200] * len(names)
    assert client.app.state.db_service is service
    assert sorted(service._connections) == sorted(names)


@pytest.mark.parametrize(
    ("raw", "writable"),
    [
        (DatabaseConnectionConfig(name="c", dialect="sqlite", read_dsn="/data/crm.sqlite"), False),
        (
            DatabaseConnectionConfig(
                name="c", dialect="sqlite", read_dsn="/data/crm.sqlite", write_dsn="/data/crm.sqlite"
            ),
            True,
        ),
        (DatabaseConnectionConfig(name="c", dialect="mysql", read_dsn="mysql://ro@h/db", ssl=True), False),
        ({"dialect": "sqlite", "path": "/data/crm.sqlite"}, False),
        ({"dialect": "mysql", "host": "h", "user": "ro", "password": "x", "ssl": True}, False),
        ({"dialect": "mysql", "host": "h", "user": "ro", "password": "x", "write": {"ssl": True}}, False),
        ({"dialect": "mysql", "host": "h", "user": "ro", "password": "x", "write": {"user": "rw", "password": "y"}}, True),
    ],
    ids=[
        "sqlite-file",
        "sqlite-file-with-write-dsn",
        "ssl-only",
        "sqlite-path-parameter",
        "ssl-parameter",
        "write-ssl-parameter",
        "write-account-parameters",
    ],
)
def test_only_an_explicit_write_dsn_or_write_account_makes_a_connection_writable(
    raw: Any, writable: bool
) -> None:
    assert db_service._has_write_credential(db_service.ConnectionConfig.from_any("c", raw)) is writable


def test_ssl_is_a_driver_setting_and_not_a_write_credential(
    make_daemon: Callable[..., dict[str, Any]], fake_drivers: list[dict[str, Any]]
) -> None:
    env = make_daemon(
        f"""
connections:
  ssl_only:
    dialect: mysql
    read_dsn: "{DSN}"
    ssl: true
  writer:
    dialect: mysql
    read_dsn: "{DSN}"
    write_dsn: "mysql://{WRITE_USER}@192.168.82.190:3306/zjsf_prod_ro"
    ssl: true
"""
    )
    client: TestClient = env["client"]
    flags = {item["name"]: item["hasWriteCredential"] for item in _list_panel(client, env)}
    assert flags == {"ssl_only": False, "writer": True}
    bridged = client.post(LIST_CONNECTIONS_URL, headers=env["bridge_headers"], json={}).json()
    assert {item["name"]: item["hasWriteCredential"] for item in bridged["connections"]} == flags

    service = client.app.state.db_service
    with pytest.raises(db_service.WriteCredentialNotConfiguredError):
        service._connect_write(service._get_config("ssl_only"))

    # ssl reaches the write account; nothing of the read account's does.
    service._connect_write(service._get_config("writer"))
    assert (fake_drivers[-1]["dsn"], fake_drivers[-1]["params"]) == (
        f"mysql://{WRITE_USER}@192.168.82.190:3306/zjsf_prod_ro",
        {"ssl": True},
    )


def _create_items(path: Path) -> None:
    """A sqlite database holding one empty table, the target of the commits below."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.commit()
    conn.close()


def _items(path: Path) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT id, name FROM items ORDER BY id").fetchall()
    finally:
        conn.close()


def _tables(path: Path) -> set[str]:
    conn = sqlite3.connect(path)
    try:
        return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        conn.close()


def test_editing_a_sqlite_connection_keeps_its_file_uri_as_written(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    db_path = tmp_path / "crm.sqlite"
    _create_items(db_path)
    uri = f"file:{db_path}?mode=ro"
    env = make_daemon(
        f'connections:\n  crm:\n    dialect: sqlite\n    read_dsn: "{uri}"\n    write_dsn: "{db_path}"\n'
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    assert _list_panel(client, env) == [
        _expected_summary(
            name="crm",
            dialect="sqlite",
            hasWriteCredential=True,
            host=None,
            port=None,
            database=None,
            user=None,
            sqlitePath=str(db_path),
            hasPassword=False,
        )
    ]

    def _edit(**overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "name": "crm",
            "previousName": "crm",
            "dialect": "sqlite",
            "sqlitePath": str(db_path),
        }
        body.update(overrides)
        return body

    # New limits, a new name: the file is the same, so the DSN stays as written, its read-only mode included.
    assert client.post("/connections", headers=headers, json=_edit(maxRowsBrowse=10)).status_code == 200
    assert client.post("/connections", headers=headers, json=_edit(name="crm_v2")).status_code == 200
    entry = _file_entries(env)["crm_v2"]
    assert (entry["read_dsn"], entry["write_dsn"], entry["max_rows_browse"]) == (uri, str(db_path), 10)

    # Once the connection names another file, the form's path replaces the DSN, and the write DSN, which
    # pointed at the old file, goes with it.
    other = tmp_path / "other.sqlite"
    _create_items(other)
    moved = client.post(
        "/connections", headers=headers, json=_edit(name="crm_v3", previousName="crm_v2", sqlitePath=str(other))
    )
    assert moved.status_code == 200, moved.text
    entry = _file_entries(env)["crm_v3"]
    assert (entry["read_dsn"], "write_dsn" in entry) == (str(other), False)
    assert moved.json()["connection"]["hasWriteCredential"] is False


def test_editing_a_sqlite_connection_keeps_a_file_uri_written_with_an_environment_variable(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EXAMPLE_DIR", str(tmp_path))
    db_path = tmp_path / "demo.sqlite"
    _create_items(db_path)
    uri = "file:${EXAMPLE_DIR}/demo.sqlite?mode=ro"
    plain = "${EXAMPLE_DIR}/demo.sqlite"
    env = make_daemon(
        f'connections:\n  demo:\n    dialect: sqlite\n    read_dsn: "{uri}"\n    write_dsn: "{db_path}"\n'
        f'  plain:\n    dialect: sqlite\n    read_dsn: "{plain}"\n'
    )
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    where = {"host": None, "port": None, "database": None, "user": None, "sqlitePath": str(db_path), "hasPassword": False}

    # The panel shows the path the placeholder stands for.
    assert _list_panel(client, env) == [
        _expected_summary(name="demo", dialect="sqlite", hasWriteCredential=True, **where),
        _expected_summary(name="plain", dialect="sqlite", **where),
    ]

    # An edit that leaves that path alone keeps every DSN exactly as written: the placeholder, the `file:` URI
    # with its read-only mode, and the explicit write DSN.
    for body in (
        {"name": "demo", "previousName": "demo", "dialect": "sqlite", "sqlitePath": str(db_path), "queryTimeoutSeconds": 45},
        {"name": "demo_v2", "previousName": "demo", "dialect": "sqlite", "sqlitePath": str(db_path), "maxRowsBrowse": 10},
    ):
        saved = client.post("/connections", headers=headers, json=body)
        assert saved.status_code == 200, saved.text
    assert saved.json()["connection"] == _expected_summary(
        name="demo_v2", dialect="sqlite", hasWriteCredential=True, maxRowsBrowse=10, queryTimeoutSeconds=45, **where
    )
    assert _file_entries(env)["demo_v2"] == {
        "name": "demo_v2",
        "dialect": "sqlite",
        "read_dsn": uri,
        "write_dsn": str(db_path),
        "max_rows_browse": 10,
        "query_timeout_seconds": 45,
    }
    kept = client.post(
        "/connections", headers=headers, json={"name": "plain", "previousName": "plain", "dialect": "sqlite", "sqlitePath": str(db_path)}
    )
    assert kept.status_code == 200, kept.text
    assert _file_entries(env)["plain"]["read_dsn"] == plain

    # The connection still opens that file...
    tested = client.post("/connections/test", headers=headers, json={"existingName": "demo_v2"})
    assert tested.json()["ok"] is True, tested.text
    service = client.app.state.db_service
    live: db_service.ConnectionConfig = service._get_config("demo_v2")
    # ...read-only, straight from the URI that was kept...
    as_if_writing = db_service._open_sqlite_connection(live.read_dsn, {}, read_only=False)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        as_if_writing.execute("INSERT INTO items (id, name) VALUES (1, 'Alpha')")
    as_if_writing.close()
    assert _items(db_path) == []
    # ...and with its write credential, through which a staging still commits.
    committed = _approve(client, env, _register_staging(env, [(1, "Alpha")], connection="demo_v2"))
    assert committed.status_code == 200, committed.text
    assert _items(db_path) == [(1, "Alpha")]

    # Once the connection names another file, the form's path replaces the DSN, and the write DSN goes with it.
    other = tmp_path / "other.sqlite"
    _create_items(other)
    moved = client.post(
        "/connections",
        headers=headers,
        json={"name": "demo_v3", "previousName": "demo_v2", "dialect": "sqlite", "sqlitePath": str(other)},
    )
    assert moved.status_code == 200, moved.text
    entry = _file_entries(env)["demo_v3"]
    assert (entry["read_dsn"], "write_dsn" in entry) == (str(other), False)


def _register_staging(
    env: dict[str, Any], rows: list[tuple[Any, ...]], *, connection: str, fingerprint: str | None = None
) -> StagingRecord:
    """A pending staging of `rows` for the table `items`, frozen the way xlsx_run_pipeline freezes one.

    `fingerprint` stands in for one frozen by something else, for a connection that is no write target.
    """
    staging_id = new_staging_id()
    table = f"staging_{staging_id}"
    duckdb_path = env["state"].config.vault_staging_dir / f"{staging_id}.duckdb"
    staged = duckdb.connect(str(duckdb_path))
    staged.execute(f"CREATE TABLE {table} (id INTEGER, name TEXT)")
    staged.executemany(f"INSERT INTO {table} VALUES (?, ?)", rows)
    staged_hash = compute_staging_hash(["id", "name"], staged.execute(f"SELECT * FROM {table}").fetchall())
    staged.close()
    record = StagingRecord(
        staging_id=staging_id,
        dataset_id="ds_staging",
        staging_hash=staged_hash,
        target_connection=connection,
        target_table="items",
        write_mode="insert",
        staging_table_name=table,
        duckdb_path=duckdb_path,
        target_fingerprint=fingerprint
        if fingerprint is not None
        else env["client"].app.state.db_service.staging_target_fingerprint(connection),
    )
    env["state"].register_staging(record)
    return record


def _approve(client: TestClient, env: dict[str, Any], staged: StagingRecord) -> Any:
    return client.post(
        f"/stagings/{staged.staging_id}/approve-commit",
        headers=env["panel_headers"],
        json={"staging_hash": staged.staging_hash},
    )


def _prod_yaml(read_dsn: str, write_dsn: str) -> str:
    return (
        f'connections:\n  prod:\n    dialect: sqlite\n    read_dsn: "{read_dsn}"\n    write_dsn: "{write_dsn}"\n'
    )


def _reload(env: dict[str, Any], yaml_text: str) -> None:
    """A hand edit of the file, loaded the way a restart would load it."""
    env["config_file"].write_text(yaml_text, encoding="utf-8")
    connections = load_config(data_dir=env["data_dir"]).connections
    env["state"].config.connections = connections
    env["client"].app.state.db_service.reload_connections(connections)


def test_a_staging_never_commits_to_a_write_target_it_was_not_prepared_for(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "prod-a.sqlite3", tmp_path / "prod-b.sqlite3"
    for path in (first, second):
        _create_items(path)
    env = make_daemon(_prod_yaml(str(first), str(first)))
    client: TestClient = env["client"]
    service = client.app.state.db_service
    write_opens: list[str | None] = []
    real_connect_write = service._connect_write

    def _recording_connect_write(cfg: Any) -> Any:
        write_opens.append(cfg.write_dsn)
        return real_connect_write(cfg)

    monkeypatch.setattr(service, "_connect_write", _recording_connect_write)

    # Prepared while `prod` wrote to its first database...
    staged = _register_staging(env, [(1, "Alpha"), (2, "Beta")], connection="prod")
    # ...which its write account is moved off by hand before anyone approves.
    _reload(env, _prod_yaml(str(first), str(second)))

    refused = _approve(client, env, staged)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "staging_target_changed"
    # Nothing was opened for writing, so neither database changed, and the staging still awaits a decision.
    assert write_opens == []
    assert (_items(first), _items(second)) == ([], [])
    assert _tables(second) == {"items"}
    assert env["state"].get_staging(staged.staging_id).status == "pending_review"

    # It is the target that decides: with the write account back on the first database, the same staging commits.
    _reload(env, _prod_yaml(str(first), str(first)))
    committed = _approve(client, env, staged)
    assert committed.status_code == 200, committed.text
    assert committed.json()["rowsAffected"] == 2
    assert (_items(first), _items(second)) == ([(1, "Alpha"), (2, "Beta")], [])

    # Deleted, then created again from the panel under the same name: a sqlite connection the panel creates has
    # no write credential, so there is nothing to commit with, which is said before anything is opened.
    staged_again = _register_staging(env, [(3, "Gamma")], connection="prod")
    assert client.post("/connections/prod/delete", headers=env["panel_headers"]).status_code == 200
    recreated = client.post(
        "/connections",
        headers=env["panel_headers"],
        json={"name": "prod", "dialect": "sqlite", "sqlitePath": str(second)},
    )
    assert recreated.status_code == 200, recreated.text
    refused_again = _approve(client, env, staged_again)
    assert refused_again.status_code == 403, refused_again.text
    assert refused_again.json()["detail"]["code"] == "write_credential_missing"
    assert (_items(first), _items(second)) == ([(1, "Alpha"), (2, "Beta")], [])
    assert write_opens == [str(first)]  # only the one commit above ever opened a write connection

    # A connection that is simply gone has nothing to write to either.
    staged_last = _register_staging(
        env, [(4, "Delta")], connection="prod", fingerprint="frozen before the connection was deleted"
    )
    assert client.post("/connections/prod/delete", headers=env["panel_headers"]).status_code == 200
    gone = _approve(client, env, staged_last)
    assert gone.status_code == 404, gone.text
    assert gone.json()["detail"]["code"] == "NO_CONNECTIONS_CONFIGURED"
    assert write_opens == [str(first)]


def test_a_staging_that_recorded_no_write_target_is_refused(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    target = tmp_path / "prod.sqlite3"
    _create_items(target)
    env = make_daemon(_prod_yaml(str(target), str(target)))
    staged = _register_staging(env, [(1, "Alpha")], connection="prod")
    # Registered by something other than xlsx_run_pipeline: nothing says where it was prepared to write.
    staged.target_fingerprint = ""

    refused = _approve(env["client"], env, staged)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "staging_target_changed"
    assert (_items(target), _tables(target)) == ([], {"items"})
    assert env["state"].get_staging(staged.staging_id).status == "pending_review"


def test_a_staging_cannot_be_committed_through_a_read_only_connection(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path
) -> None:
    db_path = tmp_path / "crm.sqlite"
    _create_items(db_path)
    env = make_daemon()
    created = env["client"].post(
        "/connections",
        headers=env["panel_headers"],
        json={"name": "crm", "dialect": "sqlite", "sqlitePath": str(db_path)},
    )
    assert created.status_code == 200, created.text

    staged = _register_staging(
        env, [(1, "Alpha")], connection="crm", fingerprint="frozen by whatever registered this staging"
    )
    # xlsx_run_pipeline refuses to stage for a connection without a write credential at all; something else
    # registered this one. The commit is refused all the same, before any connection is opened.
    refused = _approve(env["client"], env, staged)
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["code"] == "write_credential_missing"
    assert (_items(db_path), _tables(db_path)) == ([], {"items"})


def test_the_write_target_fingerprint_follows_the_target_and_not_the_password() -> None:
    def _fingerprint(dialect: str = "mysql", read_dsn: str = DSN, **fields: Any) -> str:
        return db_service.write_target_fingerprint(
            db_service.ConnectionConfig(name="ledger", dialect=dialect, read_dsn=read_dsn, **fields)
        )

    # The same write account, however it is spelled and whatever its password.
    mysql = [
        _fingerprint(write_dsn=f"mysql://{WRITE_USER}:old-pass@Db.Example/ledger?charset=utf8mb4"),
        _fingerprint(write_dsn=f"mysql://{WRITE_USER}:new-pass@db.example:3306/ledger?charset=utf8mb4"),
        _fingerprint(
            write_params={
                "host": "db.example",
                "port": 3306,
                "database": "ledger",
                "user": WRITE_USER,
                "password": "new-pass",
            }
        ),
    ]
    postgres = [
        _fingerprint(
            dialect="postgresql",
            write_dsn=f"postgresql://{WRITE_USER}:new-pass@db.example:3306/ledger?sslmode=require",
        ),
        _fingerprint(
            dialect="postgresql",
            write_dsn=f"host=db.example port=3306 dbname=ledger user={WRITE_USER} password='new-pass' sslmode=require",
        ),
    ]
    assert len(set(mysql)) == 1
    assert len(set(postgres)) == 1
    assert mysql[0] != postgres[0]  # another dialect is another target

    # Any other place or account is another target too.
    others = [
        _fingerprint(write_dsn=f"mysql://{WRITE_USER}:new-pass@db2.example:3306/ledger"),
        _fingerprint(write_dsn=f"mysql://{WRITE_USER}:new-pass@db.example:3307/ledger"),
        _fingerprint(write_dsn=f"mysql://{WRITE_USER}:new-pass@db.example:3306/ledger_v2"),
        _fingerprint(write_dsn=f"mysql://rw_other:new-pass@db.example:3306/ledger"),
    ]
    assert len(set(others)) == len(others)
    assert not set(others) & set(mysql)

    # A connection without a write credential is no write target: there is no fingerprint of it.
    with pytest.raises(db_service.WriteCredentialNotConfiguredError):
        _fingerprint()

    def _sqlite(write_dsn: str) -> str:
        return _fingerprint("sqlite", read_dsn="/data/crm.sqlite", write_dsn=write_dsn)

    # The same file, as a path, as a sqlite: URI (four slashes: an absolute path), and as a file: URI.
    same_file = ["/data/crm.sqlite", "sqlite:////data/crm.sqlite", "file:/data/crm.sqlite"]
    assert len({_sqlite(write_dsn) for write_dsn in same_file}) == 1
    assert _sqlite("/data/crm.sqlite") != _sqlite("/data/other.sqlite")
    # The parameters of a `file:` URI name another database: mode=memory is not the file at that path.
    assert _sqlite("file:/data/crm.sqlite?mode=memory") != _sqlite("/data/crm.sqlite")


def test_a_postgres_write_target_fingerprint_follows_the_address_the_host_list_and_the_account() -> None:
    def _pg(write_dsn: str) -> str:
        return db_service.write_target_fingerprint(
            db_service.ConnectionConfig(
                name="ledger", dialect="postgresql", read_dsn="host=h dbname=ledger user=ro", write_dsn=write_dsn
            )
        )

    def _keyword(**overrides: str) -> str:
        values = {
            "host": "db.example.com",
            "hostaddr": "192.0.2.1",
            "port": "5432",
            "dbname": "ledger",
            "user": WRITE_USER,
            "password": "old-pass",
            "sslmode": "verify-full",
        }
        values.update(overrides)
        return " ".join(f"{key}='{value}'" for key, value in values.items())

    # The same target, however it is spelled and whatever the password.
    same = [
        _pg(_keyword()),
        _pg(_keyword(password="n3w-pa$$")),
        _pg(_keyword(password="p@ss:word/x?y#z")),
        _pg(
            f"postgresql://{WRITE_USER}:{ENCODED_WRITE_PASSWORD}@db.example.com:5432/ledger"
            "?sslmode=verify-full&hostaddr=192.0.2.1"
        ),
    ]
    assert len(set(same)) == 1

    # libpq connects to hostaddr: another address for the same host name is another target, as are another
    # host, port, database, and account.
    others = [
        _pg(_keyword(hostaddr="192.0.2.2")),
        _pg(_keyword(host="db2.example.com")),
        _pg(_keyword(port="5433")),
        _pg(_keyword(dbname="ledger_v2")),
        _pg(_keyword(user="rw_other")),
    ]
    assert len(set(others)) == len(others)
    assert not set(others) & set(same)
    # Spelled as a URI, the other address is that same other target.
    assert others[0] == _pg(f"postgresql://{WRITE_USER}@db.example.com:5432/ledger?sslmode=verify-full&hostaddr=192.0.2.2")

    # A list of hosts and ports is one target, read as a whole. Rotating the password leaves it...
    hosts = "host=h1,h2 port=5432,5433 dbname=ledger user={user} password={password} sslmode=require"
    staged = _pg(hosts.format(user=WRITE_USER, password="'old-pass'"))
    assert staged == _pg(hosts.format(user=WRITE_USER, password="'n3w-pa$$'"))
    # ...and any other list is another target.
    for other in ("host=h1,h3 port=5432,5433", "host=h1,h2 port=5432,5434", "host=h2,h1 port=5432,5433"):
        assert _pg(f"{other} dbname=ledger user={WRITE_USER} password='n3w-pa$$' sslmode=require") != staged

    # No DSN, only parameters: read as psycopg gets them from the opener.
    def _pg_params(**write_params: Any) -> str:
        return db_service.write_target_fingerprint(
            db_service.ConnectionConfig(name="ledger", dialect="postgresql", read_dsn="host=h", write_params=write_params)
        )

    account = {"host": "db.example.com", "password": "old-pass"}
    assert _pg_params(**account, port="5432", user=WRITE_USER) == _pg_params(**account, port=5432, username=WRITE_USER)
    assert _pg_params(**account, port="5432", user=WRITE_USER) != _pg_params(**account, port=5432, dbname="ledger", user=WRITE_USER)


@pytest.mark.parametrize(
    ("dialect", "fields"),
    [
        # libpq cannot read it. Nothing of it is digested, the password least of all.
        ("postgresql", {"write_dsn": "host=h1,h2 port=5432 dbname=ledger user=rw password='s3cret-pa$$ sslmode=require"}),
        ("mysql", {"write_dsn": "mysql://rw:s3cret-pa$$@db.example/ledger", "write_params": {"port": "abc"}}),
        ("sqlite", {"write_params": {"user": "rw"}}),
    ],
    ids=["postgresql-dsn-libpq-cannot-read", "mysql-port-that-is-not-a-number", "sqlite-write-parameters-without-a-file"],
)
def test_a_write_target_that_cannot_be_read_has_no_fingerprint(dialect: str, fields: dict[str, Any]) -> None:
    with pytest.raises(db_service.WriteTargetUnreadableError) as refused:
        db_service.write_target_fingerprint(
            db_service.ConnectionConfig(name="ledger", dialect=dialect, read_dsn="/data/crm.sqlite", **fields)
        )
    assert (refused.value.status_code, refused.value.code) == (409, "write_target_unreadable")
    assert "s3cret" not in refused.value.message


class _ReachedTheWriteConnection(Exception):
    """A staging passed every check before its commit and asked for its write connection: as far as these tests go."""


def _pg_staging_yaml(write_dsn: str) -> str:
    """A PostgreSQL connection whose read account is on one host and whose write account is where `write_dsn` says."""
    return (
        "connections:\n  ledger:\n    dialect: postgresql\n"
        f"    read_dsn: \"host=db.example.com port=5432 dbname=ledger user={USER} password='{PASSWORD}'\"\n"
        f'    write_dsn: "{write_dsn}"\n'
    )


def _pg_write(**overrides: str) -> str:
    values = {
        "host": "db.example.com",
        "hostaddr": "192.0.2.1",
        "port": "5432",
        "dbname": "ledger",
        "user": WRITE_USER,
        "password": "old-pass",
        "sslmode": "verify-full",
    }
    values.update(overrides)
    return " ".join(f"{key}='{value}'" for key, value in values.items())


def test_a_staging_is_refused_once_the_write_account_is_reached_through_another_address_or_host(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    env = make_daemon(_pg_staging_yaml(_pg_write()))
    client: TestClient = env["client"]
    service = client.app.state.db_service
    opened: list[str | None] = []

    def _stop_at_the_write_connection(cfg: Any) -> Any:
        opened.append(cfg.write_dsn)
        raise _ReachedTheWriteConnection

    monkeypatch.setattr(service, "_connect_write", _stop_at_the_write_connection)

    # Prepared while the write account was reached at 192.0.2.1. The same host name, answered at another
    # address now: not what was prepared, and nothing is opened for writing.
    staged = _register_staging(env, [(1, "Alpha")], connection="ledger")
    _reload(env, _pg_staging_yaml(_pg_write(hostaddr="192.0.2.2")))
    refused = _approve(client, env, staged)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "staging_target_changed"
    assert env["state"].get_staging(staged.staging_id).status == "pending_review"
    assert opened == []

    # Only the password rotated: the same target, and the staging goes on to its write connection.
    _reload(env, _pg_staging_yaml(_pg_write(password="n3w-pa$$")))
    with pytest.raises(_ReachedTheWriteConnection):
        _approve(client, env, staged)
    assert opened == [_pg_write(password="n3w-pa$$")]

    # The same for an account reached through a list of hosts and ports: one target, read as a whole.
    hosts = {"host": "db.example.com,db2.example.com", "port": "5432,5433"}
    _reload(env, _pg_staging_yaml(_pg_write(password="n3w-pa$$", **hosts)))
    staged = _register_staging(env, [(2, "Beta")], connection="ledger")
    _reload(env, _pg_staging_yaml(_pg_write(password="r0tated", **hosts)))
    with pytest.raises(_ReachedTheWriteConnection):
        _approve(client, env, staged)
    # Another host in the list is another target.
    _reload(env, _pg_staging_yaml(_pg_write(host="db.example.com,db3.example.com", port="5432,5433", password="r0tated")))
    refused = _approve(client, env, staged)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "staging_target_changed"
    assert opened == [_pg_write(password="n3w-pa$$"), _pg_write(password="r0tated", **hosts)]
    _assert_no_secret(refused, PASSWORD, "old-pass", "n3w-pa$$")


def _upload_items_dataset(client: TestClient, env: dict[str, Any]) -> str:
    """A one-sheet dataset with the columns of the table `items`, for xlsx_run_pipeline to stage for it."""
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = "Items"
    sheet.append(["id", "name"])
    sheet.append([1, "Alpha"])
    buffer = io.BytesIO()
    workbook.save(buffer)
    uploaded = client.post(
        "/datasets",
        headers=env["panel_headers"],
        files={
            "file": (
                "items.xlsx",
                buffer.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert uploaded.status_code == 200, uploaded.text
    return uploaded.json()["datasetId"]


def _stage_for(client: TestClient, env: dict[str, Any], dataset_id: str, connection: str) -> Any:
    return client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=env["bridge_headers"],
        json={
            "dataset_id": dataset_id,
            "duckdb_sql": "SELECT id, name FROM raw_Items",
            "target_connection": connection,
            "target_table": "items",
            "exec_mode": "stage_real",
        },
    )


def test_nothing_is_staged_for_a_connection_that_is_no_readable_write_target(
    make_daemon: Callable[..., dict[str, Any]]
) -> None:
    env = make_daemon(
        "connections:\n"
        "  unreadable:\n    dialect: postgresql\n    read_dsn: \"host=db.example.com dbname=ledger user=ro\"\n"
        "    write_dsn: \"host=h1,h2 port=5432 dbname=ledger user=rw password='s3cret-pa$$ sslmode=require\"\n"
        "  read_only:\n    dialect: postgresql\n    read_dsn: \"host=db.example.com dbname=ledger user=ro\"\n"
    )
    client: TestClient = env["client"]
    dataset_id = _upload_items_dataset(client, env)

    # A write DSN that libpq cannot read has no target that could be told from any other: no staging is made
    # for it, and the refusal repeats none of the DSN.
    refused = _stage_for(client, env, dataset_id, "unreadable")
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "write_target_unreadable"
    _assert_no_secret(refused, "s3cret-pa$$")

    # Nor for a connection that has no write credential.
    denied = _stage_for(client, env, dataset_id, "read_only")
    assert denied.status_code == 403, denied.text
    assert denied.json()["detail"]["code"] == "write_credential_missing"
    assert env["state"].list_stagings() == []

    # A staging registered by other means is refused at the commit the same way, before anything is opened.
    staged = _register_staging(
        env, [(1, "Alpha")], connection="unreadable", fingerprint="frozen by whatever registered this staging"
    )
    refused = _approve(client, env, staged)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "write_target_unreadable"
    _assert_no_secret(refused, "s3cret-pa$$")
    staged = _register_staging(
        env, [(1, "Alpha")], connection="read_only", fingerprint="frozen by whatever registered this staging"
    )
    refused = _approve(client, env, staged)
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["code"] == "write_credential_missing"
    assert all(record.status == "pending_review" for record in env["state"].list_stagings())


def test_a_staging_freezes_the_write_target_of_the_connection_its_rows_were_checked_against(
    make_daemon: Callable[..., dict[str, Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "prod-a.sqlite3", tmp_path / "prod-b.sqlite3"
    for path in (first, second):
        _create_items(path)
    env = make_daemon(_prod_yaml(str(first), str(first)))
    client: TestClient = env["client"]
    service = client.app.state.db_service
    dataset_id = _upload_items_dataset(client, env)
    connect_readonly = service._connect_readonly

    def _saved_from_the_panel_meanwhile(cfg: Any) -> Any:
        # Between the request looking the connection up and reading its schema, the connection is saved from
        # the panel: its write account moves to another database.
        _reload(env, _prod_yaml(str(first), str(second)))
        return connect_readonly(cfg)

    monkeypatch.setattr(service, "_connect_readonly", _saved_from_the_panel_meanwhile)

    staged = _stage_for(client, env, dataset_id, "prod")
    assert staged.status_code == 200, staged.text
    record = env["state"].get_staging(staged.json()["stagingId"])
    checked_against = db_service.write_target_fingerprint(
        db_service.ConnectionConfig(name="prod", dialect="sqlite", read_dsn=str(first), write_dsn=str(first))
    )
    # The rows were checked against the first database: that is the target frozen on the staging, not the one
    # the connection points at by the time the staging is registered.
    assert record.target_fingerprint == checked_against
    assert record.target_fingerprint != service.staging_target_fingerprint("prod")

    # So the commit is refused, and neither database is written to.
    refused = _approve(client, env, record)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "staging_target_changed"
    assert (_items(first), _items(second)) == ([], [])


def test_a_password_with_a_run_of_digits_is_scrubbed_whole(
    make_daemon: Callable[..., dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Bounded by non-letters, the digits are exactly what the generic number mask looks for.
    password = "Vq7z#20240515#Kq9x"
    env = make_daemon()
    client: TestClient = env["client"]
    headers = env["panel_headers"]
    saved = client.post("/connections", headers=headers, json=_mysql_body("ledger_mysql", password=password))
    assert saved.status_code == 200, saved.text

    def _printing_opener(dsn: str | None, params: Any, *, timeout: int) -> Any:
        quoted = urllib.parse.quote(password, safe="")
        raise RuntimeError(f"Access denied for user, password {password} ({quoted}) from {dsn}")

    monkeypatch.setattr(db_service, "_open_mysql_connection", _printing_opener)
    failed = client.post("/connections/test", headers=headers, json={"existingName": "ledger_mysql"})
    assert failed.status_code == 200, failed.text
    # Scrubbed after the generic masks, the password would have lost its digits first, and both halves of it
    # would have stayed in the message.
    assert failed.json()["message"] == (
        "Authentication failed: Access denied for user, password <redacted> (<redacted>) from <redacted-dsn>"
    )
    for fragment in (password, "Vq7z", "Kq9x", "20240515"):
        assert fragment not in failed.text, fragment


def test_leading_whitespace_mysql_dsn_still_encodes_env_password_and_refuses_non_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    special = "p@ss.leak:9999/evil?a=1#frag"
    monkeypatch.setenv("SAFE_DATA_DB_SPECIAL", special)
    raw = " mysql://reader:${SAFE_DATA_DB_SPECIAL}@real.example.com:3306/ledger"
    expanded = expand_dsn_env_vars("mysql", raw)
    parsed = urllib.parse.urlsplit(expanded)
    assert parsed.hostname == "real.example.com"
    assert parsed.port == 3306
    assert parsed.path == "/ledger"
    assert urllib.parse.unquote(parsed.password or "") == special
    assert "ss.leak" not in (parsed.hostname or "")

    with pytest.raises(ValueError, match="not a recognized mysql URL DSN"):
        expand_dsn_env_vars("mysql", "host=real.example.com password=${SAFE_DATA_DB_SPECIAL}")


@pytest.mark.parametrize("field,value", [("service", "ledger_a"), ("servicefile", "/etc/pg_service.conf")])
@pytest.mark.parametrize("form", ["conninfo", "url_query"])
def test_postgres_service_indirect_write_dsn_is_refused_for_staging(
    make_daemon: Callable[..., dict[str, Any]],
    field: str,
    value: str,
    form: str,
) -> None:
    if form == "conninfo":
        write_dsn = f"{field}={value} user=writer"
    else:
        encoded = urllib.parse.quote(value, safe="")
        write_dsn = f"postgresql://writer:pw@primary.internal:5432/ledger?{field}={encoded}"
    env = make_daemon(
        "connections:\n"
        "  svc_conn:\n"
        "    dialect: postgresql\n"
        '    read_dsn: "host=db.example.com port=5432 dbname=ledger user=ro"\n'
        f'    write_dsn: "{write_dsn}"\n'
    )
    client: TestClient = env["client"]
    dataset_id = _upload_items_dataset(client, env)

    refused_stage = _stage_for(client, env, dataset_id, "svc_conn")
    assert refused_stage.status_code == 409, refused_stage.text
    assert refused_stage.json()["detail"]["code"] == "write_target_unreadable"

    staged = _register_staging(
        env, [(1, "Alpha")], connection="svc_conn", fingerprint="frozen-service-fingerprint"
    )
    refused_approve = _approve(client, env, staged)
    assert refused_approve.status_code == 409, refused_approve.text
    assert refused_approve.json()["detail"]["code"] == "write_target_unreadable"


@pytest.mark.parametrize("field,value", [("service", "ledger_a"), ("servicefile", "/etc/pg_service.conf")])
@pytest.mark.parametrize("form", ["conninfo", "url_query", "params_with_user", "params_only", "mixed_dsn_and_params"])
def test_postgres_service_indirect_write_target_is_always_refused_with_409(
    field: str,
    value: str,
    form: str,
) -> None:
    write_dsn: str | None = None
    write_params: dict[str, Any] = {}
    if form == "conninfo":
        write_dsn = f"{field}={value} user=writer"
    elif form == "url_query":
        encoded = urllib.parse.quote(value, safe="")
        write_dsn = f"postgresql://writer:pw@primary.internal:5432/ledger?{field}={encoded}"
    elif form == "params_with_user":
        write_params = {"user": "writer", field: value}
    elif form == "params_only":
        write_params = {field: value}
    else:
        write_dsn = "postgresql://writer:pw@primary.internal:5432/ledger"
        write_params = {field: value}

    cfg = db_service.ConnectionConfig(
        name="svc_conn",
        dialect="postgresql",
        read_dsn="host=db.example.com port=5432 dbname=ledger user=ro",
        write_dsn=write_dsn,
        write_params=write_params,
    )
    with pytest.raises(db_service.WriteTargetUnreadableError) as exc_info:
        db_service.write_target_fingerprint(cfg)
    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "write_target_unreadable"


def test_postgres_read_params_service_does_not_leak_into_write_target_fingerprint() -> None:
    cfg = db_service.ConnectionConfig(
        name="svc_read_only",
        dialect="postgresql",
        read_params={"service": "ro_svc", "servicefile": "/etc/pg_service.conf", "hostaddr": "10.0.0.2"},
        write_dsn="postgresql://writer:pw@primary.internal:5432/ledger",
    )
    fingerprint = db_service.write_target_fingerprint(cfg)
    assert len(fingerprint) == 64


@pytest.mark.parametrize(
    ("dialect", "write_params"),
    [
        ("postgresql", {"hostaddr": "10.0.0.1"}),
        ("mysql", {"service": "ledger_a"}),
        ("mysql", {"servicefile": "/etc/pg_service.conf"}),
        ("mysql", {"hostaddr": "10.0.0.1"}),
        ("sqlite", {"service": "ledger_a"}),
        ("sqlite", {"servicefile": "/etc/pg_service.conf"}),
        ("sqlite", {"hostaddr": "10.0.0.1"}),
    ],
)
def test_driver_ignored_target_params_do_not_make_connection_writable(
    dialect: str,
    write_params: dict[str, Any],
) -> None:
    read_dsn = ":memory:" if dialect == "sqlite" else f"{dialect}://ro:pw@db.example.com/ledger"
    cfg = db_service.ConnectionConfig(
        name="ro_conn",
        dialect=dialect,
        read_dsn=read_dsn,
        write_params=write_params,
    )
    assert db_service._has_write_credential(cfg) is False
    with pytest.raises(db_service.WriteCredentialNotConfiguredError) as exc_info:
        db_service.write_target_fingerprint(cfg)
    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "write_credential_missing"

