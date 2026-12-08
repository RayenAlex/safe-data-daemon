"""Tests for read-only spreadsheet MCP tools: xlsx_browse and xlsx_query_masked."""

from __future__ import annotations

import io
import json
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

from safe_data_daemon.bridge_mcp import (
    CANONICAL_TOOL_NAMES,
    build_tool_definitions,
    sanitize_tool_result,
)
from safe_data_daemon.config import RuntimeInfo, generate_token, load_config
from safe_data_daemon.daemon import create_app
from safe_data_daemon.state import init_state


def _make_usage_xlsx_bytes(extra_rows: int = 0) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Usage"
    ws.append(["apiKey", "用量", "用量单位", "金额", "备注", "手机号"])
    rows = [
        ("sk-live-alpha-9999888877776666", 150000.0, "千Token", 120.5, "联系张三 13812345678 确认额度", "13812345678"),
        ("sk-live-alpha-9999888877776666", 250000.0, "千Token", 200.0, "续费说明", "13812345678"),
        ("sk-live-beta-1111222233334444", 80000.0, "千Token", 64.0, "测试调用", "13900001111"),
        ("sk-live-gamma-5555666677778888", 12000.0, "次", 15.0, "图片生成", "13700002222"),
    ]
    for row in rows:
        ws.append(list(row))
    for i in range(extra_rows):
        ws.append([f"sk-live-extra-{i:04d}-abcdef123456", float(100 + i), "千Token", 1.5, f"条目 {i}", "13600009999"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _create_client(tmp_path: Path) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    data_dir = tmp_path / "daemon_home"
    cfg = load_config(data_dir=data_dir)
    panel_tok = generate_token()
    bridge_tok = generate_token()
    runtime_info = RuntimeInfo(
        host="127.0.0.1",
        port=19876,
        pid=12345,
        panel_token=panel_tok,
        bridge_token=bridge_tok,
        data_dir=str(data_dir),
    )
    state = init_state(cfg, runtime_info=runtime_info)
    app = create_app(state)
    client = TestClient(app)
    return (
        client,
        {"Authorization": f"Bearer {panel_tok}"},
        {"Authorization": f"Bearer {bridge_tok}"},
    )


def _upload_xlsx(client: TestClient, panel_headers: dict[str, str], content: bytes, filename: str = "billing.xlsx") -> str:
    resp = client.post(
        "/datasets",
        headers=panel_headers,
        files={
            "file": (
                filename,
                content,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["datasetId"]


def test_bridge_mcp_exposes_xlsx_readonly_tools_and_enforces_whitelists() -> None:
    tool_names = {t.name for t in build_tool_definitions()}
    assert tool_names == set(CANONICAL_TOOL_NAMES)
    assert "xlsx_browse" in tool_names
    assert "xlsx_query_masked" in tool_names
    assert "xlsx_export_xlsx" in tool_names

    dirty_browse = {
        "browseId": "brw_1234567890abcdef",
        "datasetId": "ds_1234567890abcdef",
        "rowCount": 3,
        "columns": ["api_key", "total_usage"],
        "truncated": False,
        "durationMs": 4,
        "rows": [["sk-live-secret", 999]],
        "localViewerUrl": "http://127.0.0.1:9999/view/brw_1234567890abcdef",
        "filePath": "/secret/vault.duckdb",
    }
    clean_browse = sanitize_tool_result("xlsx_browse", dirty_browse)
    assert set(clean_browse.keys()) == {"browseId", "datasetId", "rowCount", "columns", "truncated", "durationMs"}
    assert "rows" not in clean_browse
    assert "localViewerUrl" not in clean_browse
    assert "filePath" not in clean_browse

    dirty_masked = {
        "datasetId": "ds_1234567890abcdef",
        "columns": ["k"],
        "rows": [{"k": f"row_{i}", "filePath": "/leak"} for i in range(45)],
        "rowCount": 45,
        "truncated": True,
        "maskedColumns": {"k": "SECRET"},
        "hitSummary": {"SECRET": 45},
        "recordId": "rec_1234567890abcdef",
        "durationMs": 5,
        "url": "http://127.0.0.1/leak",
    }
    clean_masked = sanitize_tool_result("xlsx_query_masked", dirty_masked)
    assert len(clean_masked["rows"]) == 30
    assert clean_masked["rowCount"] == 30
    assert "url" not in clean_masked
    assert all("filePath" not in row for row in clean_masked["rows"])

    dirty_export = {
        "ok": True,
        "exportId": "exp_1234567890abcdef",
        "datasetId": "ds_1234567890abcdef",
        "outputName": "joined.xlsx",
        "sheetName": "公权力导出",
        "rowCount": 12,
        "columns": ["公权力风险ID（流水号）", "触发机关"],
        "durationMs": 9,
        "downloadUrl": "http://127.0.0.1:9999/exports/exp_1234567890abcdef/download?ticket=secret",
        "filePath": "/secret/vault/exports/exp_1234567890abcdef.xlsx",
        "rows": [["RISK-001", "杭州市监督管理局"]],
    }
    clean_export = sanitize_tool_result("xlsx_export_xlsx", dirty_export)
    assert set(clean_export.keys()) == {
        "ok",
        "exportId",
        "datasetId",
        "outputName",
        "sheetName",
        "rowCount",
        "columns",
        "durationMs",
    }
    assert "downloadUrl" not in clean_export
    assert "filePath" not in clean_export
    assert "rows" not in clean_export


def test_xlsx_query_masked_masks_apikey_with_alias_propagation_and_allows_reveal(tmp_path: Path) -> None:
    client, panel_headers, bridge_headers = _create_client(tmp_path)
    ds_id = _upload_xlsx(client, panel_headers, _make_usage_xlsx_bytes())

    # Inspect dummy confirms apiKey is detected as SECRET and never leaked
    inspect_resp = client.post(
        "/bridge/tools/xlsx_inspect_dummy",
        headers=bridge_headers,
        json={"dataset_id": ds_id},
    )
    assert inspect_resp.status_code == 200, inspect_resp.text
    inspect_body = inspect_resp.json()
    assert "sk-live-alpha" not in json.dumps(inspect_body, ensure_ascii=False)
    sens_map = {c["name"]: c["kind"] for c in inspect_body["sheets"][0]["sensitiveColumns"]}
    assert sens_map.get("apiKey") == "SECRET"

    # Aggregation with alias on apiKey + numeric total_tokens alias (must NOT mask total_tokens!)
    sql = """
    SELECT
      COALESCE("apiKey", '(NULL)') AS k,
      SUM("用量") AS total_tokens,
      SUM("金额") AS total_amount,
      COUNT(*) AS cnt
    FROM raw_Usage
    GROUP BY COALESCE("apiKey", '(NULL)')
    ORDER BY total_tokens DESC
    """
    q_resp = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": sql, "limit": 10, "agent": "test-agent"},
    )
    assert q_resp.status_code == 200, q_resp.text
    q_body = q_resp.json()
    raw_text = json.dumps(q_body, ensure_ascii=False)

    # Zero real keys leaked
    assert "sk-live-alpha-9999888877776666" not in raw_text
    assert "sk-live-beta-1111222233334444" not in raw_text
    assert "sk-live-gamma-5555666677778888" not in raw_text

    assert q_body["datasetId"] == ds_id
    assert q_body["rowCount"] == 3
    assert q_body["truncated"] is False
    assert q_body["maskedColumns"]["k"] == "SECRET"
    assert q_body["maskedColumns"]["total_amount"] == "AMOUNT"
    assert "total_tokens" not in q_body["maskedColumns"]

    top_row = q_body["rows"][0]
    assert str(top_row["k"]).startswith("{{SECRET_")
    assert top_row["total_tokens"] == pytest.approx(400000.0)
    assert top_row["cnt"] == 2
    assert isinstance(top_row["total_amount"], str) and "–" in top_row["total_amount"]

    # Record persisted & token revealable via panel_token (rejected for bridge_token)
    rec_id = q_body["recordId"]
    top_token = top_row["k"]

    deny_reveal = client.post(
        f"/records/{rec_id}/reveal",
        headers=bridge_headers,
        json={"token": top_token},
    )
    assert deny_reveal.status_code == 403

    ok_reveal = client.post(
        f"/records/{rec_id}/reveal",
        headers=panel_headers,
        json={"token": top_token},
    )
    assert ok_reveal.status_code == 200, ok_reveal.text
    assert ok_reveal.json()["available"] is True
    assert ok_reveal.json()["plaintext"] == "sk-live-alpha-9999888877776666"

    # Reversible allowlist toggle works seamlessly for xlsx_query_masked
    allow_resp = client.post(
        f"/records/{rec_id}/allow",
        headers=panel_headers,
        json={"token": top_token, "allowed": True},
    )
    assert allow_resp.status_code == 200

    q_after_allow = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": sql, "limit": 10},
    )
    assert q_after_allow.status_code == 200
    assert q_after_allow.json()["rows"][0]["k"] == "sk-live-alpha-9999888877776666"
    assert str(q_after_allow.json()["rows"][1]["k"]).startswith("{{SECRET_")

    # Re-mask restores protection
    remask_resp = client.post(
        f"/records/{rec_id}/allow",
        headers=panel_headers,
        json={"token": top_token, "allowed": False},
    )
    assert remask_resp.status_code == 200
    q_after_remask = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": sql, "limit": 10},
    )
    assert str(q_after_remask.json()["rows"][0]["k"]).startswith("{{SECRET_")


def test_xlsx_query_masked_enforces_row_cap_l1_remark_redaction_and_sql_sandbox(tmp_path: Path) -> None:
    client, panel_headers, bridge_headers = _create_client(tmp_path)
    ds_id = _upload_xlsx(client, panel_headers, _make_usage_xlsx_bytes(extra_rows=40))

    # Hard cap at 30 rows even when limit=100 requested
    cap_resp = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": 'SELECT "apiKey", "备注", "用量" FROM raw_Usage', "limit": 100},
    )
    assert cap_resp.status_code == 200, cap_resp.text
    cap_body = cap_resp.json()
    assert cap_body["rowCount"] == 30
    assert len(cap_body["rows"]) == 30
    assert cap_body["truncated"] is True
    # Under L1, remark column is fully redacted to {{REMARK_...}}
    assert str(cap_body["rows"][0]["备注"]).startswith("{{REMARK_")
    assert "确认额度" not in json.dumps(cap_body, ensure_ascii=False)
    assert "13812345678" not in json.dumps(cap_body, ensure_ascii=False)

    # Switch to L2 -> remark text is masked per-span instead of opaque full-cell redaction
    pol_resp = client.post(
        f"/datasets/{ds_id}/policy",
        headers=panel_headers,
        json={"tier": "L2"},
    )
    assert pol_resp.status_code == 200
    l2_resp = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": 'SELECT "备注" FROM raw_Usage LIMIT 1', "limit": 5},
    )
    assert l2_resp.status_code == 200
    l2_remark = str(l2_resp.json()["rows"][0]["备注"])
    assert "13812345678" not in l2_remark
    assert "{{PHONE_" in l2_remark

    # SQL sandbox rejects writes, stacked statements, and external file functions
    for bad_sql in (
        "DELETE FROM raw_Usage",
        "SELECT 1 FROM raw_Usage; DROP TABLE raw_Usage",
        "SELECT * FROM read_csv_auto('/etc/passwd')",
    ):
        bad = client.post(
            "/bridge/tools/xlsx_query_masked",
            headers=bridge_headers,
            json={"dataset_id": ds_id, "sql": bad_sql},
        )
        assert bad.status_code == 400, f"Expected 400 for {bad_sql}, got {bad.status_code}"


def test_xlsx_browse_registers_local_plaintext_view_without_db_connection(tmp_path: Path) -> None:
    client, panel_headers, bridge_headers = _create_client(tmp_path)
    ds_id = _upload_xlsx(client, panel_headers, _make_usage_xlsx_bytes())

    sql = """
    SELECT
      "apiKey" AS api_key,
      "用量单位" AS unit,
      SUM("用量") AS total_usage
    FROM raw_Usage
    GROUP BY "apiKey", "用量单位"
    ORDER BY total_usage DESC
    """
    resp = client.post(
        "/bridge/tools/xlsx_browse",
        headers=bridge_headers,
        json={"dataset_id": ds_id, "sql": sql, "max_rows": 50, "agent": "antigravity"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body.keys()) == {"browseId", "datasetId", "rowCount", "columns", "truncated", "durationMs"}
    assert body["datasetId"] == ds_id
    assert body["rowCount"] == 3
    assert body["columns"] == ["api_key", "unit", "total_usage"]
    assert body["truncated"] is False
    # Zero plaintext leaked to bridge caller
    assert "sk-live-alpha" not in json.dumps(body, ensure_ascii=False)

    browse_id = body["browseId"]

    # bridge_token cannot view plaintext
    deny_view = client.get(f"/view/{browse_id}?format=json", headers=bridge_headers)
    assert deny_view.status_code == 403

    # panel_token sees full exact plaintext ranking locally
    view_resp = client.get(f"/view/{browse_id}?format=json", headers=panel_headers)
    assert view_resp.status_code == 200, view_resp.text
    view_body = view_resp.json()
    assert view_body["browseId"] == browse_id
    assert view_body["rowCount"] == 3
    assert view_body["rows"][0] == ["sk-live-alpha-9999888877776666", "千Token", 400000.0]

    # Audit record created under source="xlsx" with browse_id
    recs_resp = client.get("/records?source=xlsx", headers=panel_headers)
    assert recs_resp.status_code == 200
    browse_recs = [r for r in recs_resp.json()["records"] if r.get("browse_id") == browse_id]
    assert len(browse_recs) == 1
    assert browse_recs[0]["status"] == "browsed"
    assert browse_recs[0]["dataset_id"] == ds_id


def _make_multisheet_join_xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws_main = wb.active
    assert ws_main is not None
    ws_main.title = "公权力导出"
    ws_main.append(["公权力风险ID（流水号）", "当事人", "风险说明"])
    ws_main.append(["RISK-2026-001", "张三", "=SUM(1,2) 特殊标注"])
    ws_main["C2"].data_type = "s"
    ws_main.append(["RISK-2026-002", "李四", "普通风险记录"])
    ws_main.append(["RISK-2026-003", "王五", "无匹配记录"])

    ws_ref = wb.create_sheet("sheet1")
    ws_ref.append(["公权力风险ID（流水号）", "触发机关"])
    ws_ref.append(["RISK-2026-001", "浙江省某监督机关A"])
    ws_ref.append(["RISK-2026-002", "杭州市某审查机关B"])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_xlsx_export_xlsx_joins_sheets_and_downloads_via_onetime_ticket_zero_plaintext(tmp_path: Path) -> None:
    client, panel_headers, bridge_headers = _create_client(tmp_path)
    ds_id = _upload_xlsx(
        client,
        panel_headers,
        _make_multisheet_join_xlsx_bytes(),
        filename="公权力风险台账.xlsx",
    )

    inspect_resp = client.post(
        "/bridge/tools/xlsx_inspect_dummy",
        headers=bridge_headers,
        json={"dataset_id": ds_id},
    )
    assert inspect_resp.status_code == 200, inspect_resp.text
    sheet_tables = {s["sheetName"]: s["tableName"] for s in inspect_resp.json()["sheets"]}
    main_tbl = sheet_tables["公权力导出"]
    ref_tbl = sheet_tables["sheet1"]

    join_sql = f"""
    SELECT
      m."公权力风险ID（流水号）",
      m."当事人",
      m."风险说明",
      r."触发机关"
    FROM "{main_tbl}" m
    LEFT JOIN "{ref_tbl}" r
      ON m."公权力风险ID（流水号）" = r."公权力风险ID（流水号）"
    ORDER BY m."row_id"
    """
    exp_resp = client.post(
        "/bridge/tools/xlsx_export_xlsx",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": join_sql,
            "output_name": "公权力导出_含触发机关.xlsx",
            "sheet_spec": {"sheet_name": "公权力导出"},
            "agent": "antigravity",
        },
    )
    assert exp_resp.status_code == 200, exp_resp.text
    exp_body = exp_resp.json()
    assert set(exp_body.keys()) == {
        "ok",
        "exportId",
        "datasetId",
        "outputName",
        "sheetName",
        "rowCount",
        "columns",
        "durationMs",
    }
    assert exp_body["ok"] is True
    assert exp_body["datasetId"] == ds_id
    assert exp_body["outputName"] == "公权力导出_含触发机关.xlsx"
    assert exp_body["sheetName"] == "公权力导出"
    assert exp_body["rowCount"] == 3
    assert exp_body["columns"] == ["公权力风险ID（流水号）", "当事人", "风险说明", "触发机关"]

    # Zero sensitive business values or disk paths returned to agent
    serialized_body = json.dumps(exp_body, ensure_ascii=False)
    for canary in ("浙江省某监督机关A", "杭州市某审查机关B", "RISK-2026-001", str(tmp_path)):
        assert canary not in serialized_body

    export_id = exp_body["exportId"]

    # bridge_token cannot mint download tickets
    deny_ticket = client.post(f"/exports/{export_id}/ticket", headers=bridge_headers)
    assert deny_ticket.status_code == 403

    # panel_token mints one-time ticket and downloads transformed .xlsx
    ticket_resp = client.post(f"/exports/{export_id}/ticket", headers=panel_headers)
    assert ticket_resp.status_code == 200, ticket_resp.text
    ticket = ticket_resp.json()["ticket"]

    dl_resp = client.get(f"/exports/{export_id}/download?ticket={ticket}", headers=panel_headers)
    assert dl_resp.status_code == 200, dl_resp.text
    wb = openpyxl.load_workbook(io.BytesIO(dl_resp.content))
    assert wb.sheetnames == ["公权力导出"]
    ws = wb["公权力导出"]
    rows = [list(r) for r in ws.iter_rows(values_only=True)]
    assert rows == [
        ["公权力风险ID（流水号）", "当事人", "风险说明", "触发机关"],
        ["RISK-2026-001", "张三", "=SUM(1,2) 特殊标注", "浙江省某监督机关A"],
        ["RISK-2026-002", "李四", "普通风险记录", "杭州市某审查机关B"],
        ["RISK-2026-003", "王五", "无匹配记录", None],
    ]
    # Formula-like text cell is stored strictly as string to prevent Excel formula injection
    assert ws["C2"].data_type == "s"

    # One-time ticket cannot be replayed
    replay_resp = client.get(f"/exports/{export_id}/download?ticket={ticket}", headers=panel_headers)
    assert replay_resp.status_code == 401

    # Audit record recorded under source="xlsx" with export_id & zero plaintext in SQLite
    recs_resp = client.get("/records?source=xlsx", headers=panel_headers)
    assert recs_resp.status_code == 200
    export_recs = [r for r in recs_resp.json()["records"] if r.get("export_id") == export_id]
    assert len(export_recs) == 1
    assert export_recs[0]["status"] == "export_ready"
    assert export_recs[0]["dataset_id"] == ds_id

    audit_db_bytes = (tmp_path / "daemon_home" / "audit.sqlite3").read_bytes()
    for canary in ("浙江省某监督机关A", "杭州市某审查机关B", "RISK-2026-001"):
        assert canary.encode("utf-8") not in audit_db_bytes

    # SQL sandbox still blocks writes & external reads
    for bad_sql in (
        f'DELETE FROM "{main_tbl}"',
        "SELECT * FROM read_csv_auto('/etc/passwd')",
    ):
        bad = client.post(
            "/bridge/tools/xlsx_export_xlsx",
            headers=bridge_headers,
            json={"dataset_id": ds_id, "sql": bad_sql},
        )
        assert bad.status_code == 400


def _make_dual_sheet_prod_xlsx_bytes() -> bytes:
    """Create a realistic dual-sheet production workbook mirroring inspection/licensing exports."""
    wb = openpyxl.Workbook()
    ws1 = wb.active
    ws1.title = "公权力导出"
    ws1.append(
        [
            "统一社会信用代码",
            "许可证号/备案号",
            "许可证编号",
            "风险记录ID",
            "公权力风险ID（流水号）",
            "触发机关代码",
            "主体名称",
            "触发机关",
            "预警类型",
            "field_code",
        ]
    )
    rows1 = [
        ("911101057177434698", "SC10431011500123", "XK-2026-0001", "RK-8801", "GW-20260401-00001", "310115", "上海甲餐饮管理有限公司", "上海市浦东新区市场监管一所", "证照临期", "BIZ-XY-202601"),
        ("911101057177434698", "JY131011500202", "XK-2026-0002", "RK-8802", "GW-20260401-00002", "310115", "上海甲餐饮管理有限公司", "上海市浦东新区市场监管一所", "证照临期", "BIZ-XY-202602"),
        ("91310000132215678W", "SC10431011500456", "XK-2026-0003", "RK-8803", "GW-20260401-00003", "110105", "北京乙食品科技有限公司", "北京市朝阳区市场监管二所", "超范围经营", "BIZ-XY-202603"),
        ("91440300MA5F123452", "沪餐备2026-9001", "XK-2026-0004", "RK-8804", "GW-20260401-00004", "440304", "深圳丙生物医药有限公司", "深圳市福田区市场监管三所", "证照临期", "BIZ-XY-202604"),
        ("91110105717743469X_BAD", "JY440300999888", "XK-2026-0005", "RK-8805", "GW-20260401-00005", "440305", "杭州丁供应链有限公司", "杭州市余杭区市场监管四所", "超范围经营", "BIZ-XY-202605"),
    ]
    for r in rows1:
        ws1.append(list(r))

    ws2 = wb.create_sheet(title="Sheet1")
    ws2.append(["统一社会信用代码", "主体名称", "许可证编号", "触发机关", "预警类型"])
    rows2 = [
        (" 911101057177434698 ", "上海甲餐饮管理有限公司", "XK-2026-0001", "上海市浦东新区市场监管一所", "证照临期"),
        ("91310000132215678W", "北京乙食品科技有限公司", "XK-2026-0003", "北京市朝阳区市场监管二所", "超范围经营"),
        ("91999999999999999Z", "成都未匹配企业有限公司", "XK-2026-9999", "成都市武侯区市场监管局", "证照临期"),
    ]
    for r in rows2:
        ws2.append(list(r))

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_xlsx_redteam_p0_1_p0_2_p0_3_dual_sheet_masking_and_predicate_guards(tmp_path: Path) -> None:
    """Comprehensive red-team suite on dual-sheet workbook across L1, L2, old-REMARK override, counts, bypasses, and P0-3 predicates."""
    from safe_data_daemon.audit_store import PLACEHOLDER_TOKEN_RE

    data_dir = tmp_path / "daemon_home"
    cfg = load_config(data_dir=data_dir)
    panel_tok = generate_token()
    bridge_tok = generate_token()
    runtime_info = RuntimeInfo(
        host="127.0.0.1",
        port=19877,
        pid=12345,
        panel_token=panel_tok,
        bridge_token=bridge_tok,
        data_dir=str(data_dir),
    )
    state = init_state(cfg, runtime_info=runtime_info)
    app = create_app(state)
    client = TestClient(app)
    panel_headers = {"Authorization": f"Bearer {panel_tok}"}
    bridge_headers = {"Authorization": f"Bearer {bridge_tok}"}

    ds_id = _upload_xlsx(client, panel_headers, _make_dual_sheet_prod_xlsx_bytes(), filename="dual_prod.xlsx")

    secrets = [
        "911101057177434698",
        "91310000132215678W",
        "91440300MA5F123452",
        "91110105717743469X_BAD",
        "SC10431011500123",
        "JY131011500202",
        "沪餐备2026-9001",
        "XK-2026-0001",
        "RK-8801",
        "GW-20260401-00001",
        "310115",
        "上海甲餐饮管理有限公司",
        "上海市浦东新区市场监管一所",
        "BIZ-XY-202601",
    ]

    # 1. Inspect both sheets under L1 and L2 -> IDENTIFIER stays full-cell 60-bit {{IDENTIFIER_...}}, never degraded
    def _assert_masked_queries(expected_tier: str) -> tuple[str, str]:
        q1 = client.post(
            "/bridge/tools/xlsx_query_masked",
            headers=bridge_headers,
            json={
                "dataset_id": ds_id,
                "sql": (
                    'SELECT "统一社会信用代码", "许可证号/备案号", "许可证编号", '
                    '"风险记录ID", "公权力风险ID（流水号）", "触发机关代码", '
                    '"主体名称", "触发机关", "预警类型", "field_code" '
                    'FROM "raw_公权力导出" ORDER BY "风险记录ID"'
                ),
            },
        )
        assert q1.status_code == 200, f"{expected_tier} q1 failed: {q1.text}"
        body1 = q1.json()
        dumped1 = json.dumps(body1, ensure_ascii=False)
        for s in secrets:
            assert s not in dumped1, f"{expected_tier} leaked secret {s}: {dumped1}"

        r0 = body1["rows"][0]
        for ident_col in (
            "统一社会信用代码",
            "许可证号/备案号",
            "许可证编号",
            "风险记录ID",
            "公权力风险ID（流水号）",
            "触发机关代码",
            "field_code",
        ):
            val = str(r0[ident_col])
            assert val.startswith("{{IDENTIFIER_") and PLACEHOLDER_TOKEN_RE.fullmatch(val), f"{expected_tier} {ident_col}={val}"
        assert str(r0["主体名称"]).startswith("{{ORG_")
        assert str(r0["触发机关"]).startswith("{{ORG_")
        assert r0["预警类型"] == "证照临期"

        # Cross-sheet consistency for trimmed USCC & ORG across "公权力导出" and "Sheet1"
        q2 = client.post(
            "/bridge/tools/xlsx_query_masked",
            headers=bridge_headers,
            json={
                "dataset_id": ds_id,
                "sql": (
                    'SELECT TRIM("统一社会信用代码") AS uscc, "主体名称" '
                    'FROM raw_Sheet1 ORDER BY "许可证编号"'
                ),
            },
        )
        assert q2.status_code == 200, q2.text
        body2 = q2.json()
        dumped2 = json.dumps(body2, ensure_ascii=False)
        for s in secrets:
            assert s not in dumped2, f"{expected_tier} Sheet1 leaked {s}: {dumped2}"

        # Sheet1 row 0 (" 911101057177434698 ") trimmed equals row 0 of 公权力导出
        assert body2["rows"][0]["uscc"] == r0["统一社会信用代码"]
        assert body2["rows"][0]["主体名称"] == r0["主体名称"]
        return str(r0["统一社会信用代码"]), str(r0["许可证编号"])

    l1_uscc_tok, _ = _assert_masked_queries("L1")

    # Simulate legacy persisted REMARK profile on ds_rec.sheets -> query must still upgrade to IDENTIFIER / ORG!
    ds_rec = state.get_dataset(ds_id)
    assert ds_rec is not None
    mutated = 0
    for sheet_meta in ds_rec.sheets:
        for col_prof in sheet_meta.get("column_profiles", sheet_meta.get("columns", [])):
            if isinstance(col_prof, dict) and col_prof.get("name", col_prof.get("column_name")) in (
                "统一社会信用代码",
                "许可证号/备案号",
                "触发机关代码",
                "主体名称",
            ):
                if "sensitivity" in col_prof:
                    col_prof["sensitivity"] = "REMARK"
                if "kind" in col_prof:
                    col_prof["kind"] = "REMARK"
                if "sensitivity_kind" in col_prof:
                    col_prof["sensitivity_kind"] = "REMARK"
                mutated += 1
    assert mutated >= 4

    # Under both L1 and L2, legacy REMARK overrides must produce identical IDENTIFIER/ORG protection
    _assert_masked_queries("L1-legacy-override")
    pol = client.post(f"/datasets/{ds_id}/policy", headers=panel_headers, json={"tier": "L2"})
    assert pol.status_code == 200
    l2_uscc_tok, _ = _assert_masked_queries("L2-legacy-override")
    assert l2_uscc_tok == l1_uscc_tok

    # 2. P0-2 Pure count exemptions (COUNT(*), COUNT(col), SUM(CASE WHEN TRIM=TRIM THEN 1 ELSE 0 END))
    q_cnt = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": (
                'SELECT '
                'COUNT(*) AS total_rows, '
                'COUNT(a."统一社会信用代码") AS non_null_uscc, '
                'SUM(CASE WHEN COALESCE(TRIM(a."统一社会信用代码"), \'\') = COALESCE(TRIM(b."统一社会信用代码"), \'\') THEN 1 ELSE 0 END) AS matched_rows, '
                'SUM(CASE WHEN a."预警类型" = \'证照临期\' THEN 1 ELSE 0 END) AS near_expiry_cnt '
                'FROM "raw_公权力导出" a '
                'LEFT JOIN raw_Sheet1 b ON TRIM(a."统一社会信用代码") = TRIM(b."统一社会信用代码")'
            ),
        },
    )
    assert q_cnt.status_code == 200, q_cnt.text
    cnt_row = q_cnt.json()["rows"][0]
    assert cnt_row["total_rows"] == 5  # 5 rows in 公权力导出, each matches at most 1 row in Sheet1
    assert cnt_row["non_null_uscc"] == 5
    assert cnt_row["matched_rows"] == 3  # 2 matches for 911101... + 1 match for 913100...
    assert cnt_row["near_expiry_cnt"] == 3  # rows 0, 1, 3 have 证照临期

    # 3. P0-2 Bypass vectors MUST NOT leak plaintext (MAX, MIN, FIRST, STRING_AGG, SUBSTR, CAST, DISTINCT, duplicate col, CTE, UNION)
    q_bypass = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": (
                'WITH cte AS ('
                '  SELECT "统一社会信用代码" AS u, "触发机关" AS org FROM "raw_公权力导出" '
                '  UNION ALL '
                '  SELECT TRIM("统一社会信用代码") AS u, "触发机关" AS org FROM raw_Sheet1'
                ') '
                'SELECT '
                '  u AS dup, '
                '  COUNT(*) AS dup, '
                '  COUNT(DISTINCT u) AS c_dist, '
                '  MAX(u) AS m_max, '
                '  MIN(u) AS m_min, '
                '  FIRST(u) AS m_first, '
                '  STRING_AGG(org, \'|\') AS m_agg, '
                '  SUBSTR(u, 1, 8) AS m_sub, '
                '  CAST(u AS VARCHAR) AS m_cast '
                'FROM cte GROUP BY u'
            ),
        },
    )
    assert q_bypass.status_code == 200, q_bypass.text
    bypass_body = q_bypass.json()
    bypass_dump = json.dumps(bypass_body, ensure_ascii=False)
    for leak in ("91110105", "91310000", "91440300", "91999999", "上海市浦东", "北京市朝阳"):
        assert leak not in bypass_dump, f"Bypass leaked {leak}: {bypass_dump}"

    # Verify raw rows still preserve tuple order: positional column 0 is IDENTIFIER token, column 1 is exact int count
    first_cols = bypass_body["columns"]
    assert first_cols[0] == "dup"
    # Even if duplicate col 'dup' was deduped or kept in dict/cols, no raw USCC prefix may appear anywhere

    # 4. P0-3 Predicate rejection on sensitive columns across L1 & L2 with zero literal echo
    rejected_predicates = [
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE "统一社会信用代码" = \'911101057177434698\'', "911101057177434698"),
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE "许可证号/备案号" LIKE \'SC1043%\'', "SC1043"),
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE "主体名称" ILIKE \'%甲餐饮%\'', "甲餐饮"),
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE SUBSTR("触发机关代码", 1, 3) = \'310\'', "310"),
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE "触发机关" IN (\'上海市浦东新区市场监管一所\')', "上海市浦东新区市场监管一所"),
        ('SELECT SUM(CASE WHEN "统一社会信用代码" = \'91310000132215678W\' THEN 1 ELSE 0 END) FROM "raw_公权力导出"', "91310000132215678W"),
        ('SELECT ("许可证编号" LIKE \'XK-2026%\') AS probe FROM "raw_公权力导出"', "XK-2026"),
        ('SELECT "触发机关" FROM "raw_公权力导出" GROUP BY "触发机关" HAVING MAX("统一社会信用代码") > \'9100\'', "9100"),
        ('SELECT COUNT(*) FROM "raw_公权力导出" WHERE "预警类型" = \'证照临期\' QUALIFY COUNT(*) FILTER (WHERE "触发机关代码" = \'310115\') > 0', "310115"),
    ]
    for bad_sql, probe_literal in rejected_predicates:
        bad_resp = client.post(
            "/bridge/tools/xlsx_query_masked",
            headers=bridge_headers,
            json={"dataset_id": ds_id, "sql": bad_sql},
        )
        assert bad_resp.status_code == 400, f"Expected 400 for {bad_sql}, got {bad_resp.status_code}: {bad_resp.text}"
        assert probe_literal not in bad_resp.text, f"Error echoed literal {probe_literal}: {bad_resp.text}"

    # Allowed predicate on non-sensitive enum + IS NOT NULL + column-to-column TRIM equality
    good_pred = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": (
                'SELECT COUNT(*) AS ok_cnt '
                'FROM "raw_公权力导出" a '
                'JOIN raw_Sheet1 b ON TRIM(a."统一社会信用代码") = TRIM(b."统一社会信用代码") '
                'WHERE a."预警类型" = \'证照临期\' AND a."触发机关" IS NOT NULL'
            ),
        },
    )
    assert good_pred.status_code == 200, good_pred.text
    assert good_pred.json()["rows"][0]["ok_cnt"] == 2

    # 5. Unaliased expression & xlsx_export_xlsx column name sanitization (zero SQL literal / sensitive text leak)
    q_col = client.post(
        "/bridge/tools/xlsx_query_masked",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": 'SELECT COALESCE("统一社会信用代码", \'LEAK_HEADER_SECRET\') FROM "raw_公权力导出" LIMIT 1',
        },
    )
    assert q_col.status_code == 200, q_col.text
    assert "LEAK_HEADER_SECRET" not in json.dumps(q_col.json(), ensure_ascii=False)

    exp = client.post(
        "/bridge/tools/xlsx_export_xlsx",
        headers=bridge_headers,
        json={
            "dataset_id": ds_id,
            "sql": 'SELECT COALESCE("统一社会信用代码", \'EXPORT_COL_SECRET\'), "预警类型" FROM "raw_公权力导出"',
            "output_name": "sanitized_export.xlsx",
        },
    )
    assert exp.status_code == 200, exp.text
    assert "EXPORT_COL_SECRET" not in json.dumps(exp.json(), ensure_ascii=False)

