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
