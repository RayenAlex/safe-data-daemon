"""Milestone 1-3 core test suite for safe-data-daemon and bridge_mcp."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import duckdb
import httpx
import openpyxl
import pytest
from fastapi.testclient import TestClient
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from pydantic import ValidationError

from safe_data_daemon.audit_store import AuditPolicyError, AuditRecord, AuditStore, FlowStep
from safe_data_daemon.bridge_mcp import (
    CANONICAL_TOOL_NAMES,
    BridgeDaemonUnavailableError,
    DaemonBridgeClient,
    sanitize_tool_result,
)
from safe_data_daemon.config import (
    ConnectionsConfig,
    DaemonConfig,
    DatabaseConnectionConfig,
    RuntimeInfo,
    WslMountPathError,
    generate_token,
    load_config,
    read_runtime_info,
    resolve_default_data_dir,
    validate_data_dir,
)
from safe_data_daemon.daemon import (
    DaemonLockError,
    create_app,
    discover_running_daemon,
    probe_daemon_health,
    stop_running_daemon,
)
from safe_data_daemon.state import compute_commit_id, init_state, reset_state


def _make_crm_xlsx_bytes(
    *,
    canary_person: str = "绝密人物甲",
    canary_org: str = "星辰绝密控股有限公司",
    canary_phone: str = "13912345678",
    canary_amount: str = "48.5万",
    include_merged_and_formula: bool = True,
    row_count: int = 12,
) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "回款台账"
    ws.append(["订单编号", "客户公司", "联系人", "联系电话", "回款金额", "合同日期", "备注"])
    for i in range(1, row_count + 1):
        if i <= 6:
            remark = f"已核对：客户={canary_org}，金额=12000元，常规回款"
            date_val = "2026-01-15"
        elif i <= 10:
            remark = f"请找{canary_person}（{canary_phone}）确认{canary_amount}尾款，注意保密"
            date_val = "2026/01/20" if i == 7 else "2026-01-20"
        else:
            remark = f"长尾口头沟通：{canary_person}下周处理{canary_amount}"
            date_val = "2026-02-01"
        ws.append(
            [
                f"ORD-{i:04d}",
                canary_org if i % 2 == 1 else f"示例贸易{i}有限公司",
                canary_person if i % 2 == 1 else f"王五{i}",
                canary_phone if i == 1 else f"1380000{i:04d}",
                canary_amount if i == 1 else f"{i * 1000}",
                date_val,
                remark,
            ]
        )

    if include_merged_and_formula:
        ws2 = wb.create_sheet("合并与公式")
        ws2.append(["分组", "说明", "计算列"])
        ws2.append(["华东区", "合并单元格内容", "=1+2"])
        ws2.append([None, "第二行共享华东区", "=SUM(A1:A2)"])
        ws2.merge_cells("A2:A3")

    buf = io.BytesIO()
    wb.save(buf)
    wb.close()
    return buf.getvalue()


def _create_target_sqlite_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE customers_ledger (
                order_no TEXT PRIMARY KEY, -- 订单主键
                company_name TEXT NOT NULL, -- 客户公司名称
                contact_name TEXT NOT NULL, -- 联系人姓名
                mobile_no TEXT, -- 联系电话
                salary_amount TEXT, -- 金额
                contract_date DATE NOT NULL, -- 合同日期
                remark_clean TEXT -- 清洗后备注
            );
            INSERT INTO customers_ledger VALUES
                ('ORD-9001', '上海测试实业有限公司', '赵敏', '13987654321', '52000', '2026-01-01', '历史记录'),
                ('ORD-9002', '北京演示科技有限公司', '钱塘', '13711112222', '88000', '2026-01-02', '历史记录2');
            """
        )
        conn.commit()
    finally:
        conn.close()


@pytest.fixture()
def daemon_env(tmp_path: Path):
    data_dir = tmp_path / "daemon-home"
    target_db = tmp_path / "target.sqlite3"
    _create_target_sqlite_db(target_db)

    cfg = load_config(data_dir=data_dir, ensure_dirs=True)
    cfg.connections = ConnectionsConfig(
        connections={
            "crm_sqlite": DatabaseConnectionConfig(
                name="crm_sqlite",
                dialect="sqlite",
                read_dsn=str(target_db),
                write_dsn=str(target_db),
                max_rows_browse=100,
            )
        }
    )
    runtime_info = RuntimeInfo(
        pid=os.getpid(),
        port=45678,
        bridge_token=generate_token(),
        panel_token=generate_token(),
        data_dir=str(data_dir),
    )
    state = init_state(cfg, runtime_info=runtime_info)
    app = create_app(state)
    client = TestClient(app)
    yield {
        "tmp_path": tmp_path,
        "data_dir": data_dir,
        "target_db": target_db,
        "cfg": cfg,
        "runtime": runtime_info,
        "state": state,
        "app": app,
        "client": client,
        "panel_headers": {"Authorization": f"Bearer {runtime_info.panel_token}"},
        "bridge_headers": {"Authorization": f"Bearer {runtime_info.bridge_token}"},
    }
    reset_state()


def _start_daemon_subprocess(data_dir: Path, target_db: Path) -> tuple[subprocess.Popen[str], RuntimeInfo]:
    cfg_dir = data_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "connections.local.yaml").write_text(
        f"""
connections:
  crm_sqlite:
    dialect: sqlite
    read_dsn: "{target_db}"
    write_dsn: "{target_db}"
""",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "safe_data_daemon.daemon",
            "start",
            "--data-dir",
            str(data_dir),
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 15.0
    runtime_file = data_dir / "runtime.json"
    info: RuntimeInfo | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"Daemon exited early with code {proc.returncode}: {stderr}")
        info = read_runtime_info(runtime_file)
        if info is not None and probe_daemon_health(info, role="panel", timeout=1.0) is not None:
            return proc, info
        time.sleep(0.1)
    proc.terminate()
    raise AssertionError("Timed out waiting for daemon subprocess to become healthy")


# ---------------------------------------------------------------------------
# 1. OS-Native Paths, WSL2 Guard, Split Tokens & Subprocess Singleton
# ---------------------------------------------------------------------------


def test_os_native_data_dir_and_wsl2_guard(tmp_path: Path) -> None:
    mac = resolve_default_data_dir(platform_name="darwin", env={}, home=Path("/Users/alice"))
    assert mac == Path("/Users/alice/Library/Application Support/safe-data-daemon")

    win = resolve_default_data_dir(
        platform_name="win32",
        env={"LOCALAPPDATA": "C:\\Users\\alice\\AppData\\Local"},
        home=Path("C:/Users/alice"),
    )
    assert str(win).replace("\\", "/").endswith("AppData/Local/safe-data-daemon")

    linux = resolve_default_data_dir(platform_name="linux", env={}, home=Path("/home/alice"))
    assert linux == Path("/home/alice/.local/share/safe-data-daemon")

    with pytest.raises(WslMountPathError):
        validate_data_dir(Path("/mnt/c/Users/alice/safe-data"), force_wsl_check=True)

    ok_dir = validate_data_dir(tmp_path / "native-ext4", force_wsl_check=True)
    assert ok_dir.exists() or ok_dir.name == "native-ext4"


def test_split_token_isolation_and_auth_enforcement(daemon_env: dict[str, Any]) -> None:
    client: TestClient = daemon_env["client"]
    panel_h = daemon_env["panel_headers"]
    bridge_h = daemon_env["bridge_headers"]

    # Unauthenticated fails 401
    assert client.get("/health").status_code == 401
    assert client.get("/records").status_code == 401

    # /health accepts both roles
    assert client.get("/health", headers=panel_h).json()["role"] == "panel"
    assert client.get("/health", headers=bridge_h).json()["role"] == "bridge"

    # bridge_token MUST NOT access panel routes (403)
    assert client.get("/records", headers=bridge_h).status_code == 403
    assert client.get("/datasets", headers=bridge_h).status_code == 403
    assert client.post("/stagings/stg_12345678/approve-commit", json={"staging_hash": "a" * 64}, headers=bridge_h).status_code == 403

    # panel_token MUST NOT access bridge tool routes (403)
    assert client.post("/bridge/tools/db_schema", json={"connection": "crm_sqlite"}, headers=panel_h).status_code == 403


def test_bridge_never_spawns_daemon_when_absent(tmp_path: Path) -> None:
    empty_dir = tmp_path / "no-daemon"
    empty_dir.mkdir()
    bridge = DaemonBridgeClient(data_dir=empty_dir, agent="zcode")
    with pytest.raises(BridgeDaemonUnavailableError, match="not running"):
        asyncio.run(bridge.discover_and_probe())
    assert not (empty_dir / "runtime.json").exists()
    assert not (empty_dir / "daemon.lock").exists()


# ---------------------------------------------------------------------------
# 2. Real Subprocess Daemon + Concurrent Multi-Bridge Survival + Proxy Bypass
# ---------------------------------------------------------------------------


def test_concurrent_stdio_bridges_proxy_bypass_and_survive_sibling_exit(tmp_path: Path) -> None:
    data_dir = tmp_path / "sub-daemon"
    target_db = tmp_path / "target.sqlite3"
    _create_target_sqlite_db(target_db)

    proc, info = _start_daemon_subprocess(data_dir, target_db)
    try:
        # Upload an xlsx via panel_token (simulating T3 SafeDataProxy)
        xlsx_bytes = _make_crm_xlsx_bytes()
        with httpx.Client(trust_env=False, follow_redirects=False) as http:
            up = http.post(
                f"{info.base_url}/datasets",
                headers={"Authorization": f"Bearer {info.panel_token}"},
                files={
                    "file": (
                        "华东大客户台账.xlsx",
                        xlsx_bytes,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    )
                },
            )
            assert up.status_code == 200, up.text
            ds_id = up.json()["datasetId"]
            assert ds_id.startswith("ds_")

        # Run 3 concurrent stdio bridges (zcode, agy, codex) with broken HTTP_PROXY set!
        async def _exercise_bridges() -> None:
            def _make_params(agent_name: str) -> StdioServerParameters:
                env = os.environ.copy()
                env["PYTHONUTF8"] = "1"
                env["SAFE_DATA_AGENT"] = agent_name
                env["HTTP_PROXY"] = "http://127.0.0.1:59999"
                env["HTTPS_PROXY"] = "http://127.0.0.1:59999"
                return StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "safe_data_daemon.bridge_mcp", "--data-dir", str(data_dir), "--agent", agent_name],
                    env=env,
                )

            async with stdio_client(_make_params("zcode")) as (r1, w1), ClientSession(r1, w1) as s1:
                await s1.initialize()
                tools1 = await s1.list_tools()
                names1 = {t.name for t in tools1.tools}
                assert names1 == set(CANONICAL_TOOL_NAMES)
                assert "staging_commit" not in names1

                # Close zcode bridge before agy & codex run, simulating one ACP session closing
                res1 = await s1.call_tool("xlsx_inspect_dummy", {"dataset_id": ds_id})
                assert not res1.is_error
                parsed1 = json.loads(res1.content[0].text)
                assert parsed1["mode"] == "L1"
                assert parsed1["maskedRemarkSamples"] == []

            # Remaining bridges agy & codex still talk to the exact same host-owned daemon & dataset
            async with (
                stdio_client(_make_params("agy")) as (r2, w2),
                ClientSession(r2, w2) as s2,
                stdio_client(_make_params("codex")) as (r3, w3),
                ClientSession(r3, w3) as s3,
            ):
                await asyncio.gather(s2.initialize(), s3.initialize())
                r_agy, r_codex = await asyncio.gather(
                    s2.call_tool("db_schema", {"connection": "crm_sqlite"}),
                    s3.call_tool("xlsx_inspect_dummy", {"dataset_id": ds_id}),
                )
                assert not r_agy.is_error
                assert not r_codex.is_error
                schema_payload = json.loads(r_agy.content[0].text)
                assert schema_payload["tables"][0]["name"] == "customers_ledger"
                assert "订单主键" in schema_payload["tables"][0]["ddl"]

                dummy_payload = json.loads(r_codex.content[0].text)
                assert dummy_payload["sheets"][0]["sheetName"] == "回款台账"
                assert "绝密人物甲" not in json.dumps(dummy_payload, ensure_ascii=False)

        asyncio.run(_exercise_bridges())
        assert probe_daemon_health(info, role="panel") is not None
    finally:
        cfg = load_config(data_dir=data_dir, ensure_dirs=False)
        stop_running_daemon(cfg, wait_seconds=5.0)
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# 3. Bounded Ingest, L1/L2 Policy, Phase 1 NULLIF & SDC k=5
# ---------------------------------------------------------------------------


def test_xlsx_ingest_format_and_zip_bomb_guards(daemon_env: dict[str, Any]) -> None:
    client: TestClient = daemon_env["client"]
    panel_h = daemon_env["panel_headers"]

    # Reject .csv / .xls / .xlsm extensions
    for bad_name, content in [
        ("bad.csv", b"a,b\n1,2\n"),
        ("legacy.xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64),
        ("macros.xlsm", b"PK\x03\x04dummy"),
    ]:
        resp = client.post(
            "/datasets",
            headers=panel_h,
            files={"file": (bad_name, content, "application/octet-stream")},
        )
        assert resp.status_code == 400
        assert resp.json()["detail"]["code"] == "UNSUPPORTED_FORMAT"

    # Reject spoofed .xlsx containing VBA macros
    macro_buf = io.BytesIO()
    with zipfile.ZipFile(macro_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", "<workbook/>")
        zf.writestr("xl/vbaProject.bin", b"macro")
    resp_macro = client.post(
        "/datasets",
        headers=panel_h,
        files={"file": ("sneaky.xlsx", macro_buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert resp_macro.status_code == 400
    assert resp_macro.json()["detail"]["code"] == "UNSUPPORTED_FORMAT"

    # Reject ZIP inflation bomb (> max_zip_inflation_ratio = 50.0)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", "<workbook/>")
        zf.writestr("xl/huge.xml", b"A" * (1024 * 1024))
    resp_bomb = client.post(
        "/datasets",
        headers=panel_h,
        files={"file": ("bomb.xlsx", bomb_buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert resp_bomb.status_code == 413
    assert resp_bomb.json()["detail"]["code"] == "INGEST_LIMIT_EXCEEDED"


def test_canary_isolation_l1_policy_phase1_nullif_and_sdc(daemon_env: dict[str, Any]) -> None:
    client: TestClient = daemon_env["client"]
    panel_h = daemon_env["panel_headers"]
    bridge_h = daemon_env["bridge_headers"]

    canary = "绝密核心人物XYZ"
    xlsx_bytes = _make_crm_xlsx_bytes(canary_person=canary, row_count=12)
    up = client.post(
        "/datasets",
        headers=panel_h,
        files={
            "file": (
                "crm_canary.xlsx",
                xlsx_bytes,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert up.status_code == 200
    up_json = up.json()
    ds_id = up_json["datasetId"]
    assert up_json["mode"] == "L1"
    assert canary not in json.dumps(up_json, ensure_ascii=False)
    assert any("FORMULA_CACHE_MISSING" == w["code"] for w in up_json["warnings"])

    # L1 inspect_dummy returns 0 real-remark samples even when requesting 5
    dummy_resp = client.post(
        "/bridge/tools/xlsx_inspect_dummy",
        headers=bridge_h,
        json={"dataset_id": ds_id, "include_masked_text_samples": 5},
    )
    assert dummy_resp.status_code == 200
    dummy_json = dummy_resp.json()
    assert dummy_json["mode"] == "L1"
    assert dummy_json["maskedRemarkSamples"] == []
    assert canary not in json.dumps(dummy_json, ensure_ascii=False)

    # L1 strictly rejects l2_extract_spec
    l1_reject = client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=bridge_h,
        json={
            "dataset_id": ds_id,
            "duckdb_sql": "SELECT row_id, 订单编号 AS order_no, 客户公司 AS company_name, 联系人 AS contact_name, 联系电话 AS mobile_no, 回款金额 AS salary_amount, 合同日期 AS contract_date, 备注 AS remark_clean FROM raw_回款台账",
            "target_connection": "crm_sqlite",
            "target_table": "customers_ledger",
            "exec_mode": "stage_real",
            "l2_extract_spec": {
                "source_table": "raw_回款台账",
                "source_column": "备注",
                "target_columns": ["remark_clean"],
            },
        },
    )
    assert l1_reject.status_code == 403
    assert l1_reject.json()["detail"]["code"] == "L1_POLICY_VIOLATION"

    # Switch to L2 via POST /datasets/:id/policy
    pol = client.post(f"/datasets/{ds_id}/policy", headers=panel_h, json={"tier": "L2"})
    assert pol.status_code == 200
    assert pol.json()["mode"] == "L2"

    # Without Guard/Q-LLM backend configured, L2 HTTP pipeline fails closed (503 L2_FAIL_CLOSED)
    sql_phase1 = (
        "SELECT row_id, 订单编号 AS order_no, 客户公司 AS company_name, "
        "联系人 AS contact_name, 联系电话 AS mobile_no, 回款金额 AS salary_amount, "
        "合同日期 AS contract_date, "
        "regexp_extract(备注, '金额=([0-9]+元)', 1) AS remark_clean "
        "FROM raw_回款台账"
    )
    l2_fail = client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=bridge_h,
        json={
            "dataset_id": ds_id,
            "duckdb_sql": sql_phase1,
            "target_connection": "crm_sqlite",
            "target_table": "customers_ledger",
            "write_mode": "insert",
            "exec_mode": "stage_real",
            "l2_extract_spec": {
                "source_table": "raw_回款台账",
                "source_column": "备注",
                "target_columns": ["remark_clean"],
            },
        },
    )
    assert l2_fail.status_code == 503
    assert l2_fail.json()["detail"]["code"] == "L2_FAIL_CLOSED"

    # Verify Phase 1 DuckDBRunner directly: bare regexp_extract rewritten to NULLIF(..., '')
    # and unmatched rows materialized to persistent staging_unmatched_<run_id> across connections
    from safe_data_daemon.engine.duckdb_runner import DuckDBRunner, L2ExtractSpec

    runner = DuckDBRunner(vault_root=daemon_env["cfg"].vault_dir)
    ingest_res = daemon_env["app"].state.dataset_ingest_results[ds_id]
    p1 = runner.run_phase1_pipeline(
        dataset_id=ds_id,
        duckdb_sql=sql_phase1,
        exec_mode="stage_real",
        dataset_mode="L2",
        l2_extract_spec=L2ExtractSpec(
            source_table="raw_回款台账",
            source_column="备注",
            target_columns=("remark_clean",),
        ),
        dataset_meta=ingest_res,
    )
    assert p1.stats.total_rows == 12
    assert p1.stats.regex_hit_rate == pytest.approx(0.5, abs=0.01)
    assert p1.rewritten_regexp_extract_count == 1
    assert p1.unmatched_table and p1.unmatched_table.startswith("staging_unmatched_")
    assert canary not in json.dumps(p1.to_mcp_dict(), ensure_ascii=False)

    # Verify persistent staging_unmatched_<run_id> exists across a fresh DuckDB connection
    ds_rec = daemon_env["state"].get_dataset(ds_id)
    assert ds_rec is not None
    dconn = duckdb.connect(str(ds_rec.duckdb_path), read_only=True)
    try:
        unmatched_cnt = dconn.execute(f'SELECT COUNT(*) FROM "{p1.unmatched_table}"').fetchone()[0]
        assert unmatched_cnt == 6
    finally:
        dconn.close()


# ---------------------------------------------------------------------------
# 4. DB Tools, Idempotent Atomic Commit & Rollback, Ticket Download, Reveal & Zero-Plaintext
# ---------------------------------------------------------------------------


def test_db_tools_whitelist_idempotent_commit_rollback_and_exports(daemon_env: dict[str, Any]) -> None:
    client: TestClient = daemon_env["client"]
    panel_h = daemon_env["panel_headers"]
    bridge_h = daemon_env["bridge_headers"]
    target_db: Path = daemon_env["target_db"]

    # Stacked / write SQL rejected pre-execution
    bad_sql = client.post(
        "/bridge/tools/db_query_masked",
        headers=bridge_h,
        json={"connection": "crm_sqlite", "sql": "SELECT 1; DROP TABLE customers_ledger"},
    )
    assert bad_sql.status_code == 400

    # db_query_masked masks sensitive columns & generates recordId
    qm = client.post(
        "/bridge/tools/db_query_masked",
        headers=bridge_h,
        json={"connection": "crm_sqlite", "sql": "SELECT * FROM customers_ledger", "limit": 99},
    )
    assert qm.status_code == 200
    qm_json = qm.json()
    assert qm_json["rowCount"] == 2
    assert "13987654321" not in json.dumps(qm_json, ensure_ascii=False)
    assert qm_json["rows"][0]["mobile_no"].startswith("{{PHONE_")
    rec_id = qm_json["recordId"]

    # Detail view masks by default; POST /records/:id/reveal reveals in-RAM plaintext
    rec_detail = client.get(f"/records/{rec_id}", headers=panel_h)
    assert rec_detail.status_code == 200
    detail_json = rec_detail.json()
    assert "13987654321" not in json.dumps(detail_json, ensure_ascii=False)
    phone_tok = qm_json["rows"][0]["mobile_no"]

    rev = client.post(f"/records/{rec_id}/reveal", headers=panel_h, json={"token": phone_tok})
    assert rev.status_code == 200
    assert rev.json()["available"] is True
    assert rev.json()["plaintext"] == "13987654321"

    # Toggle allowlist -> recomputes count & reversible
    allow_on = client.post(
        f"/records/{rec_id}/allow",
        headers=panel_h,
        json={"token": phone_tok, "allowed": True},
    )
    assert allow_on.status_code == 200
    assert allow_on.json()["record"]["total_masked_count"] < detail_json["total_masked_count"]

    allow_off = client.post(
        f"/records/{rec_id}/allow",
        headers=panel_h,
        json={"token": phone_tok, "allowed": False},
    )
    assert allow_off.status_code == 200
    assert allow_off.json()["record"]["total_masked_count"] == detail_json["total_masked_count"]

    # db_browse returns opaque browseId only; GET /view/:id requires panel_token
    brw = client.post(
        "/bridge/tools/db_browse",
        headers=bridge_h,
        json={"connection": "crm_sqlite", "sql": "SELECT order_no, company_name FROM customers_ledger"},
    )
    assert brw.status_code == 200
    brw_json = brw.json()
    assert set(brw_json.keys()) == {"browseId", "rowCount", "columns", "durationMs"}
    assert client.get(f"/view/{brw_json['browseId']}", headers=bridge_h).status_code == 403
    assert client.get(f"/view/{brw_json['browseId']}?format=json", headers=panel_h).json()["rowCount"] == 2

    # db_export_xlsx + POST /exports/:id/ticket + single-use GET /exports/:id/download
    exp = client.post(
        "/bridge/tools/db_export_xlsx",
        headers=bridge_h,
        json={"connection": "crm_sqlite", "sql": "SELECT order_no, company_name FROM customers_ledger", "output_name": "导出台账.xlsx"},
    )
    assert exp.status_code == 200
    exp_json = exp.json()
    assert set(exp_json.keys()) == {"ok", "exportId", "rowCount", "columns", "durationMs"}
    export_id = exp_json["exportId"]

    tkt = client.post(f"/exports/{export_id}/ticket", headers=panel_h)
    assert tkt.status_code == 200
    ticket = tkt.json()["ticket"]

    # bridge_token rejected on download
    assert client.get(f"/exports/{export_id}/download?ticket={ticket}", headers=bridge_h).status_code == 403

    dl = client.get(f"/exports/{export_id}/download?ticket={ticket}", headers=panel_h)
    assert dl.status_code == 200
    assert dl.headers["cache-control"] == "no-store"
    wb_dl = openpyxl.load_workbook(io.BytesIO(dl.content))
    assert wb_dl.active.cell(2, 1).value == "ORD-9001"
    wb_dl.close()

    # Single-use ticket cannot be replayed
    assert client.get(f"/exports/{export_id}/download?ticket={ticket}", headers=panel_h).status_code == 401

    # Upload xlsx & stage rows for target DB commit + idempotency + rollback tests
    xlsx_bytes = _make_crm_xlsx_bytes(row_count=5)
    up = client.post(
        "/datasets",
        headers=panel_h,
        files={"file": ("ledger.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    ds_id = up.json()["datasetId"]

    stg = client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=bridge_h,
        json={
            "dataset_id": ds_id,
            "duckdb_sql": (
                "SELECT 订单编号 AS order_no, 客户公司 AS company_name, "
                "联系人 AS contact_name, 联系电话 AS mobile_no, 回款金额 AS salary_amount, "
                "合同日期 AS contract_date, 备注 AS remark_clean FROM raw_回款台账"
            ),
            "target_connection": "crm_sqlite",
            "target_table": "customers_ledger",
            "exec_mode": "stage_real",
        },
    )
    assert stg.status_code == 200
    stg_id = stg.json()["stagingId"]
    stg_hash = stg.json()["stagingHash"]

    diff = client.get(f"/stagings/{stg_id}/diff", headers=panel_h)
    assert diff.status_code == 200
    assert diff.json()["totalRows"] == 5

    # Mismatched staging_hash -> 409
    bad_commit = client.post(
        f"/stagings/{stg_id}/approve-commit",
        headers=panel_h,
        json={"staging_hash": "0" * 64},
    )
    assert bad_commit.status_code == 409

    # Valid commit -> atomic insert + deterministic commit_id
    ok_commit = client.post(
        f"/stagings/{stg_id}/approve-commit",
        headers=panel_h,
        json={"staging_hash": stg_hash},
    )
    assert ok_commit.status_code == 200
    commit_json = ok_commit.json()
    assert commit_json["alreadyCommitted"] is False
    assert commit_json["rowsAffected"] == 5
    assert commit_json["commitId"] == compute_commit_id(stg_id, stg_hash)

    # Duplicate approval (page refresh / retry) -> idempotent without double-write
    dup_commit = client.post(
        f"/stagings/{stg_id}/approve-commit",
        headers=panel_h,
        json={"staging_hash": stg_hash, "commit_id": commit_json["commitId"]},
    )
    assert dup_commit.status_code == 200
    assert dup_commit.json()["alreadyCommitted"] is True

    # Verify DB state and rollback on primary key conflict (ORD-0001 already committed!)
    stg_conflict = client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=bridge_h,
        json={
            "dataset_id": ds_id,
            "duckdb_sql": (
                "SELECT CASE WHEN row_id = 1 THEN 'ORD-NEW-99' ELSE 订单编号 END AS order_no, "
                "客户公司 AS company_name, 联系人 AS contact_name, 联系电话 AS mobile_no, "
                "回款金额 AS salary_amount, 合同日期 AS contract_date, 备注 AS remark_clean FROM raw_回款台账"
            ),
            "target_connection": "crm_sqlite",
            "target_table": "customers_ledger",
            "exec_mode": "stage_real",
        },
    )
    conflict_id = stg_conflict.json()["stagingId"]
    conflict_hash = stg_conflict.json()["stagingHash"]
    fail_commit = client.post(
        f"/stagings/{conflict_id}/approve-commit",
        headers=panel_h,
        json={"staging_hash": conflict_hash},
    )
    assert fail_commit.status_code == 409

    # Confirm ORD-NEW-99 was rolled back completely!
    tconn = sqlite3.connect(str(target_db))
    try:
        cnt_new = tconn.execute("SELECT COUNT(*) FROM customers_ledger WHERE order_no = 'ORD-NEW-99'").fetchone()[0]
        cnt_total = tconn.execute("SELECT COUNT(*) FROM customers_ledger").fetchone()[0]
        cnt_idem = tconn.execute("SELECT COUNT(*) FROM _safe_data_commits WHERE staging_id = ?", (conflict_id,)).fetchone()[0]
        assert cnt_new == 0
        assert cnt_total == 7  # 2 initial + 5 committed
        assert cnt_idem == 0
    finally:
        tconn.close()

    # Discard conflict staging
    disc = client.post(f"/stagings/{conflict_id}/discard", headers=panel_h)
    assert disc.status_code == 200
    assert disc.json()["status"] == "discarded"

    # Restart simulation: reveal after restart returns expired_or_restarted, and audit DB holds ZERO plaintext
    audit_db_path = daemon_env["cfg"].audit_db_path
    reset_state()
    restarted_runtime = RuntimeInfo(
        pid=os.getpid(),
        port=45679,
        bridge_token=generate_token(),
        panel_token=generate_token(),
        data_dir=str(daemon_env["data_dir"]),
    )
    restarted_state = init_state(daemon_env["cfg"], runtime_info=restarted_runtime)
    restarted_client = TestClient(create_app(restarted_state))
    rev_after = restarted_client.post(
        f"/records/{rec_id}/reveal",
        headers={"Authorization": f"Bearer {restarted_runtime.panel_token}"},
        json={"token": phone_tok},
    )
    assert rev_after.status_code == 200
    assert rev_after.json()["available"] is False
    assert rev_after.json()["reason"] == "expired_or_restarted"

    raw_sqlite_bytes = audit_db_path.read_bytes()
    for sensitive_val in (b"13987654321", b"13711112222", b"13912345678"):
        assert sensitive_val not in raw_sqlite_bytes


def test_audit_store_rejects_plaintext_or_prefix_keys(tmp_path: Path) -> None:
    store = AuditStore(tmp_path / "audit.sqlite3")
    try:
        with pytest.raises((AuditPolicyError, ValidationError), match="Forbidden sensitive key"):
            store.create_record(
                AuditRecord(
                    record_id="rec_bad1",
                    source="xlsx",
                    status="masked",
                    steps=[FlowStep(step=1, label="test")],
                    metadata={"sensitive_prefix": "张"},
                )
            )
    finally:
        store.close()


def test_sanitize_tool_result_strips_forbidden_keys() -> None:
    dirty = {
        "browseId": "brw_12345678",
        "rowCount": 5,
        "columns": ["a"],
        "durationMs": 10,
        "localViewerUrl": "http://127.0.0.1:9999/view/brw_12345678?token=secret",
        "rows": [["raw_secret"]],
    }
    clean = sanitize_tool_result("db_browse", dirty)
    assert clean == {"browseId": "brw_12345678", "rowCount": 5, "columns": ["a"], "durationMs": 10}


def test_sdc_suppression_dataset_delete_and_intercept_audit(daemon_env: dict[str, Any]) -> None:
    client: TestClient = daemon_env["client"]
    panel_h = daemon_env["panel_headers"]
    bridge_h = daemon_env["bridge_headers"]

    # Record accidental-drop intercept
    inter = client.post(
        "/records/intercept",
        headers=panel_h,
        json={"filename": "secret_payroll.xlsx", "surface": "composer_drop"},
    )
    assert inter.status_code == 200
    assert inter.json()["record"]["source"] == "intercept"
    assert inter.json()["record"]["status"] == "intercepted"

    # Build workbook with 3 bad dates (< k=5 -> suppressed) and 6 bad dates (>= k=5 -> clustered)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "日期测试"
    ws.append(["order_no", "company_name", "contact_name", "contract_date"])
    for i in range(1, 10):
        bad_date = "2026/01/01" if i <= 6 else "2026.02.02"
        ws.append([f"ORD-D-{i}", f"测试公司{i}", f"张三{i}", bad_date])
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()

    up = client.post(
        "/datasets",
        headers=panel_h,
        files={"file": ("dates.xlsx", buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert up.status_code == 200
    ds_id = up.json()["datasetId"]

    # Check list endpoints
    assert any(d["datasetId"] == ds_id for d in client.get("/datasets", headers=panel_h).json()["datasets"])
    assert any(c["name"] == "crm_sqlite" for c in client.get("/connections", headers=panel_h).json()["connections"])

    # Run pipeline -> verify SDC k=5 clustering & suppression
    res = client.post(
        "/bridge/tools/xlsx_run_pipeline",
        headers=bridge_h,
        json={
            "dataset_id": ds_id,
            "duckdb_sql": "SELECT order_no, company_name, contact_name, contract_date FROM raw_日期测试",
            "target_connection": "crm_sqlite",
            "target_table": "customers_ledger",
            "exec_mode": "stage_real",
        },
    )
    assert res.status_code == 200
    clusters = res.json()["sdcErrorClusters"]
    assert any(c["pattern"] == "YYYY/MM/DD" and c["count"] == 6 and not c["suppressed"] for c in clusters)
    assert any(c["suppressed"] is True and c["count"] is None and "<5 rows (suppressed)" in c["countDisplay"] for c in clusters)
    assert "张三" not in json.dumps(clusters, ensure_ascii=False)

    # Delete dataset cleans up Vault .xlsx, DuckDB, and stagings
    ds_rec = daemon_env["state"].get_dataset(ds_id)
    assert ds_rec is not None
    xlsx_path = ds_rec.vault_xlsx_path
    duck_path = ds_rec.duckdb_path
    assert xlsx_path.exists()
    assert duck_path.exists()

    deleted = client.post(f"/datasets/{ds_id}/delete", headers=panel_h)
    assert deleted.status_code == 200
    assert not xlsx_path.exists()
    assert not duck_path.exists()
    assert client.get(f"/datasets/{ds_id}/preview", headers=panel_h).status_code == 404


def test_stale_runtime_recovery_and_mysql_innodb_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safe_data_daemon.config import write_runtime_info
    from safe_data_daemon.daemon import _check_existing_under_lock
    from safe_data_daemon.db_service import DbService, NonTransactionalEngineError

    data_dir = tmp_path / "stale-lock"
    cfg = load_config(data_dir=data_dir, ensure_dirs=True)

    # Dead PID runtime.json is cleanly recovered
    dead_info = RuntimeInfo(
        pid=999999,
        port=49111,
        bridge_token=generate_token(),
        panel_token=generate_token(),
        data_dir=str(data_dir),
    )
    write_runtime_info(cfg.runtime_file, dead_info)
    monkeypatch.setattr("safe_data_daemon.daemon.is_pid_alive", lambda pid: False)
    assert _check_existing_under_lock(cfg, health_timeout=0.2) is None
    assert not cfg.runtime_file.exists()

    # Live PID that fails health within grace refuses to steal lock
    live_info = RuntimeInfo(
        pid=os.getpid(),
        port=49112,
        bridge_token=generate_token(),
        panel_token=generate_token(),
        data_dir=str(data_dir),
    )
    write_runtime_info(cfg.runtime_file, live_info)
    monkeypatch.setattr("safe_data_daemon.daemon.is_pid_alive", lambda pid: True)
    with pytest.raises(DaemonLockError, match="refusing to steal live lock"):
        _check_existing_under_lock(cfg, health_timeout=0.1, alive_pid_grace=0.2)

    # MySQL non-InnoDB table check
    class _FakeCursor:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def execute(self, sql, params=None):
            pass
        def fetchone(self):
            return ("MyISAM",)

    class _FakeMySqlConn:
        def cursor(self):
            return _FakeCursor()

    svc = DbService()
    with pytest.raises(NonTransactionalEngineError, match="InnoDB required"):
        svc._assert_mysql_innodb(_FakeMySqlConn(), "legacy_tbl")

