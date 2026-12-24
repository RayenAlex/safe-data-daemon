"""Focused regression tests for every verified Codex code review finding (P0-2..P1-9 + re-check catches)."""

from __future__ import annotations

import asyncio
import datetime
import io
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

import duckdb
import httpx
import openpyxl
import pytest
from fastapi.testclient import TestClient

from safe_data_daemon.audit_store import PlaceholderVault
from safe_data_daemon.bridge_mcp import (
    BridgeDaemonUnavailableError,
    BridgeHttpError,
    DaemonBridgeClient,
    _format_safe_mcp_error,
)
from safe_data_daemon.config import (
    ConnectionsConfig,
    DatabaseConnectionConfig,
    QllmBackendConfig,
    RuntimeInfo,
    generate_token,
    load_config,
)
from safe_data_daemon.daemon import create_app
from safe_data_daemon.db_service import (
    DbService,
    SqlValidationError,
    StagingHashMismatchError,
    _infer_alias_strategies_from_sql,
    _infer_positional_strategies_from_sql,
    detect_sensitive_column_kind,
    sanitize_sql_for_audit,
    validate_masked_query_predicates,
)
from safe_data_daemon.engine.duckdb_runner import (
    DuckDBRunner,
    L2ExtractSpec,
    L2FailClosedError,
)
from safe_data_daemon.engine.l2_extract_worker import L2ExtractWorker
from safe_data_daemon.masking.guard_onnx import AstrLinkGuardRunner, GuardSpan, GuardUnavailableError
from safe_data_daemon.masking.pipeline import MaskingPipeline
from safe_data_daemon.state import StagingRecord, StagingStateConflictError, init_state


def _make_xlsx_bytes(rows: list[list[Any]], *, extra_sheets: dict[str, list[list[Any]]] | None = None) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    for row in rows:
        ws.append(row)
    if extra_sheets:
        for title, srows in extra_sheets.items():
            ws2 = wb.create_sheet(title=title)
            for r in srows:
                ws2.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_p0_3_sql_literals_sanitized_including_pg_dollar_backslash_and_wal(tmp_path: Path) -> None:
    """SQL literals (single-quoted, backslash-escaped, PG dollar-quoted, long digits) must never hit SQLite or WAL."""
    db_path = tmp_path / "prod.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, phone TEXT, salary INTEGER, status TEXT)")
    conn.execute("INSERT INTO users VALUES (1, '13987654321', 48500, 'active')")
    conn.commit()
    conn.close()

    cfg = load_config(data_dir=tmp_path / "data", ensure_dirs=True)
    cfg.connections = ConnectionsConfig(
        connections={
            "prod": DatabaseConnectionConfig(
                name="prod",
                dialect="sqlite",
                read_dsn=str(db_path),
                write_dsn=str(db_path),
            )
        }
    )
    state = init_state(
        cfg,
        RuntimeInfo(
            pid=os.getpid(),
            port=46001,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(cfg.data_dir),
        ),
    )
    db_svc = DbService(config=cfg, state=state)

    secret_phone = "13987654321"
    secret_dqs = "sqlite_dqs_secret"
    db_svc.db_query_masked(
        "prod",
        f'SELECT id, status, salary AS s, COUNT(*) AS cnt, \'{secret_phone}\', "{secret_dqs}" FROM users WHERE status = \'active\' GROUP BY id, status, salary',
    )
    with pytest.raises(SqlValidationError) as pred_exc:
        db_svc.db_query_masked(
            "prod",
            f"SELECT COUNT(*) FROM users WHERE phone = '{secret_phone}'",
        )
    assert secret_phone not in str(pred_exc.value)
    db_svc.db_browse("prod", f'SELECT \'{secret_phone}\', "{secret_dqs}", id FROM users WHERE phone = "{secret_phone}"')
    db_svc.db_export_xlsx("prod", f'SELECT \'{secret_phone}\', "{secret_dqs}", id FROM users WHERE phone = "{secret_phone}"', "out.xlsx")

    # Check main SQLite DB, WAL, and SHM file bytes (including SQLite DQS double-quoted string literals & column names!)
    state.audit_store._conn.execute("PRAGMA wal_checkpoint(FULL)")
    wal_path = Path(f"{cfg.audit_db_path}-wal")
    shm_path = Path(f"{cfg.audit_db_path}-shm")
    raw_bytes = (
        cfg.audit_db_path.read_bytes()
        + (wal_path.read_bytes() if wal_path.exists() else b"")
        + (shm_path.read_bytes() if shm_path.exists() else b"")
    )
    assert secret_phone.encode("utf-8") not in raw_bytes
    assert secret_dqs.encode("utf-8") not in raw_bytes

    # Verify MySQL double-quoted string literal redaction
    mysql_sanitized = sanitize_sql_for_audit(
        'SELECT * FROM users WHERE phone = "13987654321" AND note = "my\\"mysql_secret"',
        dialect="mysql",
    )
    assert "13987654321" not in mysql_sanitized
    assert "mysql_secret" not in mysql_sanitized

    # Verify state-machine lexer sanitization across PG dollar-quoted (non-ASCII + combining accents),
    # escape strings, nested block comments, line comments, PG standard-conforming trailing backslash,
    # hex literals, and fail-closed on unterminated strings.
    pg_sanitized = sanitize_sql_for_audit(
        "SELECT * /* outer /* 13987654321 */ nested_secret */ FROM u "
        "WHERE note = $标签$13987654321 secret$标签$ "
        "AND tag2 = $e\u0301$13987654321 accent_secret$e\u0301$ "
        "AND e1 = E'a\\'13987654321' "
        "AND p1 = 'trailing\\' AND p2 = 'pg_secret_val' "
        "AND h = 0x13987654321 -- line_secret 13987654321",
        dialect="postgres",
    )
    for leaked in ("13987654321", "secret", "accent_secret", "nested_secret", "pg_secret_val", "line_secret"):
        assert leaked not in pg_sanitized
    assert sanitize_sql_for_audit("SELECT 'unterminated 13987654321") == "<redacted invalid SQL>"


def test_p0_2_cte_alias_and_float_phone_masking_preserve_counts(tmp_path: Path) -> None:
    """CTE aliases propagate sensitivity to outer SELECT; float-encoded integers get phone PII check; COUNT(*) stays intact."""
    db_path = tmp_path / "prod.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE payroll (id INTEGER PRIMARY KEY, salary INTEGER, contact_num REAL, status TEXT)")
    conn.execute("INSERT INTO payroll VALUES (1, 48500, 13912345678.0, 'ok')")
    conn.execute("CREATE TABLE bonuses (id INTEGER PRIMARY KEY, bonus_amt INTEGER)")
    conn.execute("INSERT INTO bonuses VALUES (1, 9200)")
    conn.commit()
    conn.close()

    cfg = load_config(data_dir=tmp_path / "data", ensure_dirs=True)
    cfg.connections = ConnectionsConfig(
        connections={"prod": DatabaseConnectionConfig(name="prod", dialect="sqlite", read_dsn=str(db_path))}
    )
    state = init_state(
        cfg,
        RuntimeInfo(
            pid=os.getpid(),
            port=46002,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(cfg.data_dir),
        ),
    )
    db_svc = DbService(
        config=cfg,
        state=state,
        masking_rules={"columns": {"bonus_amt": {"kind": "AMOUNT", "strategy": "range"}}},
    )

    res = db_svc.db_query_masked(
        "prod",
        "WITH cte AS (SELECT status, salary AS mid_pay, contact_num AS c_raw FROM payroll) "
        "SELECT COUNT(*) AS cnt, status, mid_pay AS final_x, c_raw AS c FROM cte GROUP BY status, mid_pay, c_raw",
    )
    row = res["rows"][0]
    assert row["cnt"] == 1
    assert row["status"] == "ok"
    assert row["final_x"] != 48500  # propagated across CTE -> outer alias
    assert row["c"] != 13912345678.0  # float-encoded integer CN phone masked

    # Explicit CTE output column list (including compact `)AS(`) propagates sensitivity while keeping
    # COUNT(*) with omitted `AS` alias (even reusing a sensitive column name) unmasked.
    res_cte_cols = db_svc.db_query_masked(
        "prod",
        "WITH cte(renamed_val)AS(SELECT salary FROM payroll) SELECT renamed_val FROM cte",
    )
    assert res_cte_cols["rows"][0]["renamed_val"] != 48500

    res_count_no_as = db_svc.db_query_masked(
        "prod",
        "WITH cte(salary) AS (SELECT salary FROM payroll) SELECT COUNT(*) salary FROM cte",
    )
    assert res_count_no_as["rows"][0]["salary"] == 1

    # Derived table subquery + UNION ALL + SELECT * lineage via sqlglot AST
    res_subquery = db_svc.db_query_masked(
        "prod",
        "SELECT x FROM (SELECT salary AS x FROM payroll) sub",
    )
    assert res_subquery["rows"][0]["x"] != 48500

    res_union = db_svc.db_query_masked(
        "prod",
        "SELECT salary AS x FROM payroll UNION ALL SELECT id AS x FROM payroll",
    )
    assert res_union["rows"][0]["x"] != 48500

    res_star_cte = db_svc.db_query_masked(
        "prod",
        "WITH cte AS (SELECT salary AS masked_col FROM payroll) SELECT * FROM cte",
    )
    assert res_star_cte["rows"][0]["masked_col"] != 48500

    # Base table `SELECT *` expanded inside CTE with explicit column renaming -> salary position still masked!
    res_base_star_cte = db_svc.db_query_masked(
        "prod",
        "WITH cte(c1, c2, c3, c4) AS (SELECT * FROM payroll) SELECT c1, c2, c4 FROM cte",
    )
    assert res_base_star_cte["rows"][0]["c1"] == 1
    assert res_base_star_cte["rows"][0]["c2"] != 48500
    assert res_base_star_cte["rows"][0]["c4"] == "ok"

    # JOIN ... USING (id) coalesces duplicate `id` so right-table configured `bonus_amt` stays aligned at position c5!
    res_join_using = db_svc.db_query_masked(
        "prod",
        "WITH cte(c1, c2, c3, c4, c5) AS (SELECT * FROM payroll JOIN bonuses USING (id)) "
        "SELECT c1, c2, c4, c5 FROM cte",
    )
    assert res_join_using["rows"][0]["c1"] == 1
    assert res_join_using["rows"][0]["c2"] != 48500
    assert res_join_using["rows"][0]["c4"] == "ok"
    assert res_join_using["rows"][0]["c5"] != 9200

    # Verify PostgreSQL & MySQL column ordering for NATURAL JOIN and multi-column USING:
    # - PG NATURAL JOIN: common cols first (left-table order) -> (id, salary, note)
    pg_cfg = DatabaseConnectionConfig(name="pg_prod", dialect="postgres", read_dsn="postgresql://u:p@127.0.0.1/d")
    pg_nat = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3) AS (SELECT * FROM t1 NATURAL JOIN t2) SELECT c1, c2, c3 FROM cte",
        ["c1", "c2", "c3"],
        pg_cfg,
        {},
        base_table_schemas={"t1": ["salary", "id"], "t2": ["id", "note"]},
    )
    assert "c2" in pg_nat and "c1" not in pg_nat and "c3" not in pg_nat

    # - PG multi-col USING(k2, k1): USING list order first -> (k2, k1, salary, note)
    pg_using = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3, c4) AS (SELECT * FROM t1 JOIN t2 USING (k2, k1)) SELECT c1, c2, c3, c4 FROM cte",
        ["c1", "c2", "c3", "c4"],
        pg_cfg,
        {"columns": {"k2": {"kind": "ID_CARD", "strategy": "pseudonym"}}},
        base_table_schemas={"t1": ["k1", "salary", "k2"], "t2": ["k2", "k1", "note"]},
    )
    assert "c1" in pg_using and "c3" in pg_using and "c2" not in pg_using and "c4" not in pg_using

    # - MySQL multi-col USING(k2, k1): coalesced cols first in FIRST-TABLE order -> (k1, k2, salary, note)
    mysql_cfg = DatabaseConnectionConfig(name="my_prod", dialect="mysql", read_dsn="mysql://u:p@127.0.0.1/d")
    my_using = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3, c4) AS (SELECT * FROM t1 JOIN t2 USING (k2, k1)) SELECT c1, c2, c3, c4 FROM cte",
        ["c1", "c2", "c3", "c4"],
        mysql_cfg,
        {"columns": {"k2": {"kind": "ID_CARD", "strategy": "pseudonym"}}},
        base_table_schemas={"t1": ["k1", "salary", "k2"], "t2": ["k2", "k1", "note"]},
    )
    assert "c2" in my_using and "c3" in my_using and "c1" not in my_using and "c4" not in my_using

    # - MySQL NATURAL JOIN: common cols first in first-table order -> (id, salary, note)
    my_nat = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3) AS (SELECT * FROM t1 NATURAL JOIN t2) SELECT c1, c2, c3 FROM cte",
        ["c1", "c2", "c3"],
        mysql_cfg,
        {},
        base_table_schemas={"t1": ["salary", "id"], "t2": ["id", "note"]},
    )
    assert "c2" in my_nat and "c1" not in my_nat and "c3" not in my_nat

    # - MySQL RIGHT JOIN USING & NATURAL RIGHT JOIN (with right-only col before common cols):
    #   coalesced cols in right-table order -> (k2, k1, note, salary)
    my_right = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3, c4) AS (SELECT * FROM t1 RIGHT JOIN t2 USING (k1, k2)) SELECT c1, c2, c3, c4 FROM cte",
        ["c1", "c2", "c3", "c4"],
        mysql_cfg,
        {"columns": {"k2": {"kind": "ID_CARD", "strategy": "pseudonym"}}},
        base_table_schemas={"t1": ["k1", "salary", "k2"], "t2": ["note", "k2", "k1"]},
    )
    assert "c1" in my_right and "c4" in my_right and "c2" not in my_right and "c3" not in my_right

    my_nat_right = _infer_alias_strategies_from_sql(
        "WITH cte(c1, c2, c3, c4) AS (SELECT * FROM t1 NATURAL RIGHT JOIN t2) SELECT c1, c2, c3, c4 FROM cte",
        ["c1", "c2", "c3", "c4"],
        mysql_cfg,
        {"columns": {"k2": {"kind": "ID_CARD", "strategy": "pseudonym"}}},
        base_table_schemas={"t1": ["k1", "salary", "k2"], "t2": ["note", "k2", "k1"]},
    )
    assert "c1" in my_nat_right and "c4" in my_nat_right and "c2" not in my_nat_right and "c3" not in my_nat_right


def test_p0_4_mcp_error_allowlist_blocks_all_paths_urls_and_untrusted_codes(tmp_path: Path) -> None:
    # Arbitrary raw paths, spaces, root files, Windows paths, loopback URLs, and untrusted codes
    # can NEVER appear in MCP error responses because responses use compile-time safe templates only.
    hostile_msg = (
        "Failed at http://127.0.0.1:49210/bridge/tools/x missing "
        "'/Users/my user/Library/Application Support/safe-data/model.onnx', "
        "'/secret.json', /srv/custom deploy/safe data/runtime.json "
        'and "C:\\Program Files\\Safe Data\\vault\\a.xlsx"'
    )
    for exc, expected_code in [
        (BridgeDaemonUnavailableError(hostile_msg), "DAEMON_UNAVAILABLE"),
        (BridgeHttpError(403, hostile_msg, code="L1_POLICY_VIOLATION"), "L1_POLICY_VIOLATION"),
        (BridgeHttpError(500, hostile_msg, code="/srv/evil/code"), "DAEMON_ERROR"),
        (ValueError(hostile_msg), "INVALID_TOOL"),
    ]:
        code, safe_msg = _format_safe_mcp_error(exc)
        assert code == expected_code
        combined = f"{code} {safe_msg}"
        for forbidden in ("/Users/", "Application Support", "secret.json", "/srv/", "custom deploy", "Program Files", "127.0.0.1"):
            assert forbidden not in combined

    # Missing runtime.json error itself must not include arbitrary data_dir paths (e.g. under /srv or spaces)
    missing_dir = tmp_path / "custom space dir" / "srv_data"
    bridge = DaemonBridgeClient(data_dir=missing_dir)
    with pytest.raises(BridgeDaemonUnavailableError) as exc_info:
        bridge._read_and_validate_runtime()
    assert "custom space dir" not in str(exc_info.value)
    assert str(missing_dir) not in str(exc_info.value)


def test_p1_1_tz_timestamp_stable_and_drift_rejected_and_p1_2_blocks_delete(tmp_path: Path) -> None:
    """Tz-aware timestamps produce identical staging_hash at commit; drift fails 409; committing blocks discard & delete."""
    data_dir = tmp_path / "data"
    cfg = load_config(data_dir=data_dir, ensure_dirs=True)
    target_db = tmp_path / "target.sqlite3"
    conn = sqlite3.connect(str(target_db))
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, ts TEXT)")
    conn.commit()
    conn.close()

    cfg.connections = ConnectionsConfig(
        connections={
            "prod": DatabaseConnectionConfig(
                name="prod", dialect="sqlite", read_dsn=str(target_db), write_dsn=str(target_db)
            )
        }
    )
    state = init_state(
        cfg,
        RuntimeInfo(
            pid=os.getpid(),
            port=46003,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(data_dir),
        ),
    )
    runner = DuckDBRunner(cfg.vault_staging_dir)
    xlsx_path = cfg.vault_incoming_dir / "ds_deadbeef00000001.xlsx"
    xlsx_path.parent.mkdir(parents=True, exist_ok=True)
    xlsx_path.write_bytes(
        _make_xlsx_bytes([["id", "name", "ts"], [1, "Alpha", datetime.datetime(2026, 12, 4, 1, 0, 0)]])
    )
    ingest = runner.ingest_xlsx(
        xlsx_path, dataset_id="ds_deadbeef00000001", original_filename="items.xlsx", mode="L1"
    )
    # Include a TIMESTAMPTZ expression so DuckDB strips/normalizes timezone during persistence
    pipe = runner.run_phase1_pipeline(
        dataset_id="ds_deadbeef00000001",
        duckdb_sql="SELECT CAST(id AS INTEGER) AS id, name, TIMESTAMPTZ '2026-12-04 01:00:00+08' AS ts FROM raw_sheet1",
        exec_mode="stage_real",
        dataset_mode="L1",
    )

    from safe_data_daemon.state import DatasetRecord

    state.register_dataset(
        DatasetRecord(
            dataset_id="ds_deadbeef00000001",
            filename="items.xlsx",
            vault_xlsx_path=xlsx_path,
            duckdb_path=ingest.duckdb_path,
            tier="L1",
        )
    )
    # What xlsx_run_pipeline freezes on every staging it registers: where the write account lives.
    db_svc = DbService(config=cfg, state=state)
    stg = StagingRecord(
        staging_id=pipe.staging_id or "",
        dataset_id="ds_deadbeef00000001",
        staging_hash=pipe.staging_hash or "",
        target_connection="prod",
        target_table="items",
        write_mode="insert",
        staging_table_name=pipe.staging_table or "",
        duckdb_path=ingest.duckdb_path,
        target_fingerprint=db_svc.staging_target_fingerprint("prod"),
    )
    state.register_staging(stg)

    # P1-2: Claiming committing blocks BOTH discard_staging AND delete_dataset!
    claimed, already = state.claim_staging_for_commit(stg.staging_id, stg.staging_hash)
    assert not already and claimed.status == "committing"
    with pytest.raises(StagingStateConflictError):
        state.discard_staging(stg.staging_id)
    with pytest.raises(StagingStateConflictError):
        state.delete_dataset("ds_deadbeef00000001")
    state.release_staging_commit_claim(stg.staging_id)

    # P1-1: Unmodified tz-aware snapshot commits cleanly with identical re-computed hash!
    ok_res = db_svc.approve_and_commit_staging(stg, staging_hash=stg.staging_hash)
    assert ok_res["rowsAffected"] == 1

    # P1-1: Mutate DuckDB staging snapshot -> DbService re-hashes and rejects!
    dconn = duckdb.connect(str(ingest.duckdb_path), read_only=False)
    try:
        dconn.execute(f'UPDATE "{stg.staging_table_name}" SET name = \'TAMPERED\'')
    finally:
        dconn.close()

    with pytest.raises(StagingHashMismatchError):
        db_svc.approve_and_commit_staging(stg, staging_hash=stg.staging_hash)


def test_p1_5_guard_timeout_returns_immediately_without_blocking() -> None:
    """Hung ONNX inference must fail closed near timeout instead of waiting for worker thread exit."""
    def slow_finder(_text: str) -> list[GuardSpan]:
        time.sleep(2.5)
        return []

    runner = AstrLinkGuardRunner(mock_finder=slow_finder, inference_timeout_seconds=0.15)
    t0 = time.perf_counter()
    with pytest.raises(GuardUnavailableError):
        runner.find_spans("张三在深圳工作", timeout_seconds=0.15)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.8


def test_p1_4_l2_downgrade_cancels_queued_and_retry_batches(tmp_path: Path) -> None:
    """Downgrading dataset mid-run cancels BOTH queued batches and in-flight retry attempts after backoff."""
    db_file = tmp_path / "ds_l2.duckdb"
    dconn = duckdb.connect(str(db_file))
    dconn.execute("CREATE TABLE staging_stg_deadbeef00000001 (row_id INTEGER, remark VARCHAR, extracted VARCHAR)")
    dconn.execute("CREATE TABLE staging_unmatched_run1 (row_id INTEGER, remark VARCHAR, missing_fields VARCHAR)")
    dconn.execute("INSERT INTO staging_stg_deadbeef00000001 VALUES (1, '备注内容1', NULL)")
    dconn.execute("INSERT INTO staging_unmatched_run1 VALUES (1, '备注内容1', '[\"extracted\"]')")
    dconn.close()

    vault = PlaceholderVault()
    guard = AstrLinkGuardRunner(mock_finder=lambda _t: [])
    pipeline = MaskingPipeline(vault=vault, guard=guard)
    calls = 0
    authorized = True

    async def failing_then_downgraded(_payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal calls, authorized
        calls += 1
        authorized = False  # User downgrades L2 -> L1 during retry backoff!
        raise httpx.ConnectError("transient failure")

    worker = L2ExtractWorker(
        pipeline,
        qllm_backend=QllmBackendConfig(
            name="m",
            base_url="https://mock.invalid/v1",
            model="m",
            batch_size=1,
            max_concurrency=1,
            max_retries=2,
        ),
        qllm_requester=failing_then_downgraded,
    )

    with pytest.raises(L2FailClosedError):
        asyncio.run(
            worker.run(
                duckdb_path=db_file,
                dataset_id="ds_deadbeef00000002",
                dataset_tier="L2",
                staging_id="stg_deadbeef00000001",
                run_id="run1",
                l2_extract_spec=L2ExtractSpec(
                    source_table="raw_sheet1",
                    source_column="remark",
                    target_columns=("extracted",),
                ),
                batch_size=1,
                authorize_batch=lambda: authorized,
            )
        )
    assert calls == 1  # Retry attempt aborted before second outbound call!


def test_p1_6_and_p1_7_multisheet_preview_counts_and_chunked_upload_limit(tmp_path: Path) -> None:
    """Multi-sheet preview accumulates detection counts accurately; oversized chunked upload without Content-Length returns 413."""
    cfg = load_config(data_dir=tmp_path / "data", ensure_dirs=True)
    cfg.masking_rules.xlsx_limits.max_file_size_bytes = 20_000
    panel_tok = generate_token()
    runtime = RuntimeInfo(
        pid=os.getpid(),
        port=46004,
        bridge_token=generate_token(),
        panel_token=panel_tok,
        data_dir=str(cfg.data_dir),
    )
    state = init_state(cfg, runtime)
    app = create_app(state)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {panel_tok}"}

    # P1-6: Include a sheet literally named "Raw" (forbidden as a dict key in audit metadata!)
    # plus 20 occurrences on Sheet1 and 20 on Raw -> count == 40, re-previewing Raw stays 40, HTTP 200!
    xlsx_bytes = _make_xlsx_bytes(
        [["姓名", "手机号"], *[["张明", "13911112222"] for _ in range(20)]],
        extra_sheets={"Raw": [["姓名", "手机号"], *[["张明", "13911112222"] for _ in range(20)]]},
    )
    up = client.post(
        "/datasets",
        headers=headers,
        files={"file": ("staff.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert up.status_code == 200, up.text
    ds = up.json()
    dataset_id = ds["dataset_id"]
    record_id = ds["audit_record_id"]

    p1 = client.get(f"/datasets/{dataset_id}/preview", params={"sheet": "Sheet1", "limit": 20}, headers=headers)
    assert p1.status_code == 200
    phone_token = p1.json()["sheets"][0]["rows"][0]["spans"]["手机号"][0]["token"]

    p2 = client.get(f"/datasets/{dataset_id}/preview", params={"sheet": "Raw", "limit": 20}, headers=headers)
    assert p2.status_code == 200
    p2_repeat = client.get(f"/datasets/{dataset_id}/preview", params={"sheet": "Raw", "limit": 20}, headers=headers)
    assert p2_repeat.status_code == 200

    rec = client.get(f"/records/{record_id}", headers=headers).json()
    phone_det = next(d for d in rec["detections"] if d["token"] == phone_token)
    assert phone_det["count"] == 40

    rev = client.post(f"/records/{record_id}/reveal", headers=headers, json={"token": phone_token})
    assert rev.status_code == 200 and rev.json()["plaintext"] == "13911112222"

    # P1-3: Corrupted Vault DuckDB file returns 503 staging_diff_unavailable (never 500)
    corrupt_db = cfg.vault_staging_dir / "corrupt_staging.duckdb"
    corrupt_db.write_bytes(b"not a valid duckdb file")
    corrupt_stg = StagingRecord(
        staging_id="stg_deadbeef00000099",
        dataset_id=dataset_id,
        staging_hash="0" * 64,
        target_connection="prod",
        target_table="items",
        write_mode="insert",
        staging_table_name="staging_stg_deadbeef00000099",
        duckdb_path=corrupt_db,
    )
    state.register_staging(corrupt_stg)
    diff_resp = client.get(f"/stagings/{corrupt_stg.staging_id}/diff", headers=headers)
    assert diff_resp.status_code == 503
    assert diff_resp.json()["detail"]["code"] == "staging_diff_unavailable"

    # P1-7: Oversized chunked stream exceeding max_file_size_bytes by just 500 bytes (still under +64 KiB)
    # is rejected 413 mid-stream without spooling temp files or leaving incoming vault files behind.
    incoming_before = set(cfg.vault_incoming_dir.iterdir())

    def _slightly_oversized_stream():
        boundary = b"----testboundary"
        yield b"--" + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="big.xlsx"\r\nContent-Type: application/octet-stream\r\n\r\n'
        yield b"A" * 10_000
        yield b"B" * 10_500  # 20_500 > 20_000 max_file_size_bytes (and total body < 20_000 + 65_536)
        yield b"\r\n--" + boundary + b"--\r\n"

    big_resp = client.post(
        "/datasets",
        headers={**headers, "Content-Type": "multipart/form-data; boundary=----testboundary"},
        content=_slightly_oversized_stream(),
    )
    assert big_resp.status_code == 413
    assert set(cfg.vault_incoming_dir.iterdir()) == incoming_before

    # P1-7: Missing closing multipart boundary returns 400 and cleans up partial file
    truncated_body = (
        b"------testboundary\r\n"
        b'Content-Disposition: form-data; name="file"; filename="trunc.xlsx"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
        + xlsx_bytes
    )
    trunc_resp = client.post(
        "/datasets",
        headers={**headers, "Content-Type": "multipart/form-data; boundary=----testboundary"},
        content=truncated_body,
    )
    assert trunc_resp.status_code == 400
    assert set(cfg.vault_incoming_dir.iterdir()) == incoming_before

    # P1-7: RFC 5987 filename*-only upload (with non-empty language tag `zh-CN`) works cleanly
    small_xlsx = _make_xlsx_bytes([["姓名"], ["张明"]])
    ext_body = (
        b"------testboundary\r\n"
        b"Content-Disposition: form-data; name=\"file\"; filename*=UTF-8'zh-CN'%E6%B5%8B%E8%AF%95.xlsx\r\n"
        b"Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\r\n\r\n"
        + small_xlsx
        + b"\r\n------testboundary--\r\n"
    )
    ext_resp = client.post(
        "/datasets",
        headers={**headers, "Content-Type": "multipart/form-data; boundary=----testboundary"},
        content=ext_body,
    )
    assert ext_resp.status_code == 200, ext_resp.text
    assert ext_resp.json()["filename"] == "测试.xlsx"

    # P1-7: Task cancellation (asyncio.CancelledError / BaseException) mid-upload cleans up partial Vault file
    incoming_before_cancel = set(cfg.vault_incoming_dir.iterdir())

    async def _run_cancelled_upload() -> None:
        chunk_sent = asyncio.Event()

        async def _slow_stream():
            yield (
                b"------cancelboundary\r\n"
                b'Content-Disposition: form-data; name="file"; filename="cancel.xlsx"\r\n'
                b"Content-Type: application/octet-stream\r\n\r\n"
                + b"PK\x03\x04"
                + b"X" * 4096
            )
            chunk_sent.set()
            await asyncio.sleep(10)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            task = asyncio.create_task(
                ac.post(
                    "/datasets",
                    headers={**headers, "Content-Type": "multipart/form-data; boundary=----cancelboundary"},
                    content=_slow_stream(),
                )
            )
            await chunk_sent.wait()
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(_run_cancelled_upload())
    assert set(cfg.vault_incoming_dir.iterdir()) == incoming_before_cancel


def test_p1_8_and_p1_9_excel_formula_cells_and_standalone_browse_lru(tmp_path: Path) -> None:
    """String values starting with '=' stay explicit text; standalone DbService evicts >32 browse views."""
    db_path = tmp_path / "prod.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, label TEXT, amount INTEGER)")
    conn.execute("INSERT INTO notes VALUES (1, '=SUM(A1:A2)', 100)")
    conn.commit()
    conn.close()

    cfg = load_config(data_dir=tmp_path / "data", ensure_dirs=True)
    cfg.connections = ConnectionsConfig(
        connections={"prod": DatabaseConnectionConfig(name="prod", dialect="sqlite", read_dsn=str(db_path))}
    )
    state = init_state(
        cfg,
        RuntimeInfo(
            pid=os.getpid(),
            port=46005,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(cfg.data_dir),
        ),
    )
    db_svc = DbService(config=cfg, state=state)

    exp = db_svc.db_export_xlsx("prod", "SELECT id, label, amount FROM notes", "notes.xlsx")
    export_path = cfg.vault_exports_dir / f"{exp['exportId']}.xlsx"
    wb = openpyxl.load_workbook(export_path, data_only=False)
    ws = wb.active
    assert ws["B2"].data_type == "s"
    assert ws["B2"].value == "=SUM(A1:A2)"
    assert ws["C2"].value == 100
    wb.close()

    brw = db_svc.db_browse("prod", "SELECT id, label FROM notes")
    assert len(db_svc._browse_views) == 0  # Stored strictly in bounded DaemonState
    assert state.get_browse_view(brw["browseId"]) is not None

    # Standalone DbService without DaemonState maintains true LRU (cap 32): reading ids[0] keeps it alive while ids[1] is evicted
    standalone = DbService(config=cfg, state=None)
    ids = [standalone.db_browse("prod", "SELECT id, label FROM notes")["browseId"] for _ in range(32)]
    assert standalone.get_browse_view(ids[0]) is not None  # Touch oldest -> becomes MRU
    newest = standalone.db_browse("prod", "SELECT id, label FROM notes")["browseId"]
    assert len(standalone._browse_views) == 32
    assert standalone.get_browse_view(ids[0]) is not None
    assert standalone.get_browse_view(ids[1]) is None
    assert standalone.get_browse_view(newest) is not None


def test_db_p0_1_p0_2_p0_3_redteam_identifiers_positional_slots_allowlist_and_predicates(tmp_path: Path) -> None:
    """Red-team DB regression suite covering IDENTIFIER, positional strategies, counts, allowlist isolation, and predicate guards."""
    from safe_data_daemon.audit_store import PLACEHOLDER_TOKEN_RE

    assert detect_sensitive_column_kind("统一社会信用代码") == "IDENTIFIER"
    assert detect_sensitive_column_kind("uscc") == "IDENTIFIER"
    assert detect_sensitive_column_kind("license_no") == "IDENTIFIER"
    assert detect_sensitive_column_kind("permit_code") == "IDENTIFIER"
    assert detect_sensitive_column_kind("agency_code") == "IDENTIFIER"
    assert detect_sensitive_column_kind("触发机关代码") == "IDENTIFIER"
    assert detect_sensitive_column_kind("risk_record_id") == "IDENTIFIER"
    assert detect_sensitive_column_kind("主体名称") == "ORG"
    assert detect_sensitive_column_kind("触发机关") == "ORG"
    assert detect_sensitive_column_kind("entity_name") == "ORG"
    assert detect_sensitive_column_kind("预警类型") is None
    assert detect_sensitive_column_kind("order_id") is None

    db_a_path = tmp_path / "prod_a.sqlite3"
    conn_a = sqlite3.connect(str(db_a_path))
    conn_a.execute(
        """
        CREATE TABLE records (
            id INTEGER PRIMARY KEY,
            uscc TEXT,
            license_no TEXT,
            agency_code TEXT,
            entity_name TEXT,
            dept_name TEXT,
            status TEXT,
            risk_type TEXT
        )
        """
    )
    conn_a.execute(
        """
        CREATE TABLE partners (
            id INTEGER PRIMARY KEY,
            uscc TEXT,
            permit_code TEXT,
            entity_name TEXT
        )
        """
    )
    conn_a.executemany(
        "INSERT INTO records VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (1, "911101057177434698", "SC10431011500123", "310115", "上海甲餐饮有限公司", "浦东市场监管一所", "warn", "证照临期"),
            (2, "911101057177434698", "JY131011500202", "310115", "上海甲餐饮有限公司", "浦东市场监管一所", "active", "正常"),
            (3, "91310000132215678W", "SC10431011500456", "110105", "北京乙食品有限公司", "朝阳市场监管二所", "warn", "超范围经营"),
        ],
    )
    conn_a.executemany(
        "INSERT INTO partners VALUES (?, ?, ?, ?)",
        [
            (10, " 911101057177434698 ", "SC10431011500123", "合作方甲"),
            (11, "91440300MA5F123452", "JY440300999999", "合作方丙"),
        ],
    )
    conn_a.commit()
    conn_a.close()

    db_b_path = tmp_path / "prod_b.sqlite3"
    conn_b = sqlite3.connect(str(db_b_path))
    conn_b.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, entity_name TEXT, status TEXT)")
    conn_b.execute("INSERT INTO records VALUES (1, '深圳保密实体有限公司', 'active')")
    conn_b.commit()
    conn_b.close()

    cfg = load_config(data_dir=tmp_path / "data", ensure_dirs=True)
    cfg.connections = ConnectionsConfig(
        connections={
            "prod_a": DatabaseConnectionConfig(name="prod_a", dialect="sqlite", read_dsn=str(db_a_path)),
            "prod_b": DatabaseConnectionConfig(name="prod_b", dialect="sqlite", read_dsn=str(db_b_path)),
        }
    )
    state = init_state(
        cfg,
        RuntimeInfo(
            pid=os.getpid(),
            port=46006,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            data_dir=str(cfg.data_dir),
        ),
    )
    db_svc = DbService(config=cfg, state=state)

    # P0-1: Strong identifiers and ORG columns are masked in DB query output
    res_base = db_svc.db_query_masked(
        "prod_a",
        "SELECT id, uscc, license_no, agency_code, entity_name, dept_name, status, risk_type FROM records ORDER BY id",
    )
    row0 = res_base["rows"][0]
    assert PLACEHOLDER_TOKEN_RE.fullmatch(str(row0["uscc"])) and str(row0["uscc"]).startswith("{{IDENTIFIER_")
    assert PLACEHOLDER_TOKEN_RE.fullmatch(str(row0["license_no"])) and str(row0["license_no"]).startswith("{{IDENTIFIER_")
    assert PLACEHOLDER_TOKEN_RE.fullmatch(str(row0["agency_code"])) and str(row0["agency_code"]).startswith("{{IDENTIFIER_")
    assert str(row0["entity_name"]).startswith("{{ORG_")
    assert str(row0["dept_name"]).startswith("{{ORG_")
    assert row0["status"] == "warn"
    assert row0["risk_type"] == "证照临期"
    # Cross-row identical USCC maps to same deterministic placeholder
    assert res_base["rows"][0]["uscc"] == res_base["rows"][1]["uscc"]
    assert res_base["rows"][0]["uscc"] != res_base["rows"][2]["uscc"]

    # P0-2: Positional strategy inference handles duplicate column names without count shadowing sensitive slot
    pos = _infer_positional_strategies_from_sql(
        "SELECT r.uscc AS val, COUNT(*) AS val FROM records r GROUP BY r.uscc",
        ["val", "val"],
        cfg.connections.connections["prod_a"],
        {},
        base_table_schemas={"records": ["id", "uscc", "license_no", "agency_code", "entity_name", "dept_name", "status", "risk_type"]},
    )
    assert pos[0] is not None and pos[0].get("kind") == "IDENTIFIER"
    assert pos[1] == {"skip": True}

    # P0-2: Pure counts stay numeric while MAX / STRING_AGG / SUBSTR / CAST / COUNT(DISTINCT) remain masked
    res_agg = db_svc.db_query_masked(
        "prod_a",
        """
        SELECT
            SUM(CASE WHEN r.status = 'warn' THEN 1 ELSE 0 END) AS warn_cnt,
            COUNT(DISTINCT r.uscc) AS distinct_cnt,
            MAX(r.uscc) AS max_u,
            GROUP_CONCAT(r.license_no, ',') AS agg_lic,
            SUBSTR(r.uscc, 1, 6) AS sub_u,
            CAST(r.agency_code AS TEXT) AS cast_agency,
            (r.entity_name || ':' || r.uscc) AS combined
        FROM records r
        """,
    )
    agg_row = res_agg["rows"][0]
    assert agg_row["warn_cnt"] == 2
    assert agg_row["distinct_cnt"] != 2 and str(agg_row["distinct_cnt"]).startswith("{{")
    for k in ("max_u", "agg_lic", "sub_u", "cast_agency", "combined"):
        assert str(agg_row[k]).startswith("{{"), f"{k} leaked: {agg_row[k]}"
    assert str(agg_row["combined"]).startswith("{{IDENTIFIER_")  # IDENTIFIER > ORG priority
    dumped_agg = str(agg_row)
    assert "911101" not in dumped_agg
    assert "SC1043" not in dumped_agg
    assert "310115" not in dumped_agg

    # P0-2: Allowed column-to-column join with SUM(CASE WHEN COALESCE(TRIM(...)) ...) preserves count
    res_join = db_svc.db_query_masked(
        "prod_a",
        """
        SELECT SUM(CASE WHEN COALESCE(TRIM(r.uscc), '') = TRIM(p.uscc) THEN 1 ELSE 0 END) AS match_cnt
        FROM records r
        JOIN partners p ON TRIM(r.uscc) = TRIM(p.uscc)
        WHERE r.uscc IS NOT NULL
        """,
    )
    assert res_join["rows"][0]["match_cnt"] == 2

    # P0-2: Allowlist bound strictly to (connection, source_table, source_column); bare names are ignored
    db_svc._masking_rules_dict["table_rules"] = {"prod_a.records": {"allowed_columns": ["entity_name"]}}
    db_svc._masking_rules_dict["allow_columns"] = ["dept_name"]
    ok_allow = db_svc.db_query_masked("prod_a", "SELECT entity_name FROM records WHERE id = 1")
    assert ok_allow["rows"][0]["entity_name"] == "上海甲餐饮有限公司"

    # Same column name in different table, aliased from different column, or in prod_b must stay masked
    deny_partner = db_svc.db_query_masked("prod_a", "SELECT entity_name FROM partners WHERE id = 10")
    assert str(deny_partner["rows"][0]["entity_name"]).startswith("{{ORG_")
    deny_alias = db_svc.db_query_masked("prod_a", "SELECT dept_name AS entity_name FROM records WHERE id = 1")
    assert str(deny_alias["rows"][0]["entity_name"]).startswith("{{ORG_")
    deny_conn = db_svc.db_query_masked("prod_b", "SELECT entity_name FROM records WHERE id = 1")
    assert str(deny_conn["rows"][0]["entity_name"]).startswith("{{ORG_")

    # P0-3: Predicate probes rejected pre-execution with zero sensitive literal echoed
    bad_queries = [
        ("SELECT COUNT(*) FROM records WHERE uscc = '911101057177434698'", "911101057177434698"),
        ("SELECT COUNT(*) FROM records WHERE license_no LIKE 'SC1043%'", "SC1043"),
        ("SELECT COUNT(*) FROM records WHERE dept_name GLOB '*浦东*'", "浦东"),
        ("SELECT COUNT(*) FROM records WHERE SUBSTR(uscc, 1, 4) = '9111'", "9111"),
        ("SELECT dept_name FROM records GROUP BY dept_name HAVING MAX(uscc) > '9100'", "9100"),
        ("SELECT SUM(CASE WHEN uscc = '911101057177434698' THEN 1 ELSE 0 END) FROM records", "911101057177434698"),
        ("SELECT COUNT(*) FROM records WHERE UPPER(dept_name) IN ('X_SECRET_DEPT')", "X_SECRET_DEPT"),
        ("SELECT (uscc LIKE '91%') AS probe FROM records", "91%"),
    ]
    for bad_sql, secret_frag in bad_queries:
        with pytest.raises(SqlValidationError) as exc_info:
            db_svc.db_query_masked("prod_a", bad_sql)
        assert secret_frag not in str(exc_info.value)

    # Unaliased sensitive expression with SQL literal must not leak literal via engine-generated column name
    res_col = db_svc.db_query_masked(
        "prod_a",
        "SELECT COALESCE(uscc, 'FALLBACK_911101057177434698') FROM records WHERE id = 1",
    )
    assert all("FALLBACK_911101057177434698" not in c for c in res_col["columns"])
    assert res_col["columns"] == ["COALESCE(uscc, '?')"]
    assert str(res_col["rows"][0][res_col["columns"][0]]).startswith("{{IDENTIFIER_")

