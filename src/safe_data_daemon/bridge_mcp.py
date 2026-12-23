"""Stateless stdio MCP Bridge for safe-data-daemon (discovery-only, 10 canonical tools)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
import mcp.types as types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .config import (
    LOOPBACK_HOST,
    RuntimeInfo,
    read_runtime_info,
    resolve_default_data_dir,
)

logger = logging.getLogger(__name__)

DEFAULT_TOOL_TIMEOUT_SECONDS = 120.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 2.0

CANONICAL_TOOL_NAMES: tuple[str, ...] = (
    "db_list_connections",
    "db_schema",
    "db_browse",
    "db_query_masked",
    "db_export_xlsx",
    "xlsx_inspect_dummy",
    "xlsx_browse",
    "xlsx_query_masked",
    "xlsx_export_xlsx",
    "xlsx_run_pipeline",
)

_CONNECTION_ARG_DESCRIPTION = (
    "Configured database connection name. Call db_list_connections first to discover the available connection names."
)

_FORBIDDEN_OUTPUT_KEYS: frozenset[str] = frozenset(
    {
        "localViewerUrl",
        "downloadUrl",
        "stagingViewerUrl",
        "viewerUrl",
        "url",
        "filePath",
        "duckdbPath",
        "duckdb_path",
        "vault_xlsx_path",
        "panel_token",
        "bridge_token",
        "read_dsn",
        "write_dsn",
        "dsn",
    }
)


class BridgeDaemonUnavailableError(RuntimeError):
    """Raised when runtime.json is absent or the host-owned daemon fails /health."""


class BridgeHttpError(RuntimeError):
    """Raised when the daemon returns an HTTP error or redirect for a bridge tool call."""

    def __init__(self, status_code: int, message: str, *, code: str = "BRIDGE_HTTP_ERROR") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def ensure_utf8_stdio() -> None:
    """Guarantee UTF-8 stdio streams even if invoked without PYTHONUTF8=1 on Windows."""
    os.environ.setdefault("PYTHONUTF8", "1")
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def build_tool_definitions() -> list[types.Tool]:
    """Return the 10 canonical FR-2 MCP tools (never exposes staging_commit)."""
    return [
        types.Tool(
            name="db_list_connections",
            description=(
                "List the database connections configured in safe-data-daemon and available to this agent, so a "
                "connection name never has to be guessed. Returns only connections[{name, dialect, "
                "hasWriteCredential}] and count (zero hosts, ports, users, credentials, DSNs, or paths). "
                "Call this FIRST, before db_schema, db_query_masked, db_browse, db_export_xlsx, or "
                "xlsx_run_pipeline, and pass a returned name as connection / target_connection. "
                "count == 0 means no database connection is configured: do not guess names, ask the user to "
                "configure read-only connections in connections.local.yaml and reload the daemon."
            ),
            input_schema={
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="db_schema",
            description=(
                "Inspect table list, DDL, column types/comments, indexes, and estimated row counts "
                "for a configured MySQL/PostgreSQL/SQLite connection using read-only credentials."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "connection": {
                        "type": "string",
                        "description": _CONNECTION_ARG_DESCRIPTION,
                    },
                    "table": {
                        "type": "string",
                        "description": "Optional single table name to inspect.",
                    },
                },
                "required": ["connection"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="db_browse",
            description=(
                "Execute a single read-only SQL query and register a local plaintext viewer. "
                "Returns only opaque browseId, rowCount, columns, and durationMs (zero business rows or URLs)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "connection": {
                        "type": "string",
                        "description": _CONNECTION_ARG_DESCRIPTION,
                    },
                    "sql": {"type": "string", "description": "Single-statement SELECT / WITH / EXPLAIN query."},
                    "max_rows": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5000,
                        "default": 500,
                        "description": "Maximum rows to retain in the local browse view.",
                    },
                },
                "required": ["connection", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="db_query_masked",
            description=(
                "Run a read-only SQL query capped at <= 30 rows with automatic column-pattern and "
                "multi-layer text masking so masked samples can be inspected safely."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "connection": {
                        "type": "string",
                        "description": _CONNECTION_ARG_DESCRIPTION,
                    },
                    "sql": {"type": "string", "description": "Single-statement SELECT / WITH / EXPLAIN query."},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "default": 30,
                        "description": "Row cap (hard limit 30).",
                    },
                },
                "required": ["connection", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="db_export_xlsx",
            description=(
                "Stream a read-only SQL query result directly to an isolated .xlsx export in the daemon Vault. "
                "Returns opaque exportId and summary only (zero disk paths or capability URLs)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "connection": {
                        "type": "string",
                        "description": _CONNECTION_ARG_DESCRIPTION,
                    },
                    "sql": {"type": "string", "description": "Single-statement SELECT / WITH / EXPLAIN query."},
                    "output_name": {
                        "type": "string",
                        "default": "export.xlsx",
                        "description": "Suggested download filename ending in .xlsx.",
                    },
                    "sheet_spec": {
                        "type": "object",
                        "description": "Optional worksheet formatting metadata (e.g. sheet_name).",
                    },
                },
                "required": ["connection", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="xlsx_inspect_dummy",
            description=(
                "Inspect an uploaded .xlsx dataset schema, inferred sensitive columns, and 5-10 pure-synthetic "
                "Dummy Twin rows. Under L1, returns 0 real-remark samples; under authorized L2, up to 5 masked samples."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dataset_id": {"type": "string", "description": "Opaque dataset ID (ds_...)."},
                    "sheet": {"type": "string", "description": "Optional worksheet name or raw_<table> name."},
                    "include_masked_text_samples": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "default": 0,
                        "description": "Number of 5-layer masked remark samples (only allowed under L2).",
                    },
                },
                "required": ["dataset_id"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="xlsx_browse",
            description=(
                "Execute a single read-only DuckDB SELECT / WITH query against an uploaded .xlsx dataset's "
                "raw_<sheet> tables and register a local plaintext viewer in T3 Code (no DB connection required). "
                "Returns only opaque browseId, datasetId, rowCount, columns, truncated, and durationMs "
                "(zero business rows or URLs)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dataset_id": {"type": "string", "description": "Opaque dataset ID (ds_...)."},
                    "sql": {
                        "type": "string",
                        "description": "Single-statement read-only DuckDB SELECT / WITH query reading raw_<sheet> tables.",
                    },
                    "max_rows": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5000,
                        "default": 500,
                        "description": "Maximum rows to retain in the local plaintext viewer.",
                    },
                },
                "required": ["dataset_id", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="xlsx_query_masked",
            description=(
                "Run a read-only DuckDB SELECT / WITH query against an uploaded .xlsx dataset's raw_<sheet> "
                "tables capped at <= 30 rows (no DB connection required). Sensitive columns (including apiKey, "
                "phone, ID card, org, amount, etc.) are automatically masked with reversible placeholders so "
                "aggregations and rankings can be answered safely while the user reveals original values locally."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dataset_id": {"type": "string", "description": "Opaque dataset ID (ds_...)."},
                    "sql": {
                        "type": "string",
                        "description": "Single-statement read-only DuckDB SELECT / WITH query reading raw_<sheet> tables.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "default": 30,
                        "description": "Row cap (hard limit 30).",
                    },
                },
                "required": ["dataset_id", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="xlsx_export_xlsx",
            description=(
                "Execute a single read-only DuckDB SELECT / WITH query against an uploaded .xlsx dataset's "
                "raw_<sheet> tables (e.g., multi-sheet JOIN, adding/cleaning columns, filtering) and stream "
                "the transformed result directly to a new .xlsx file in the daemon Vault (no DB connection "
                "required). Returns opaque exportId and summary only (zero business rows, disk paths, or URLs); "
                "the user downloads the exported .xlsx from T3 Code's Masking Records panel."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dataset_id": {"type": "string", "description": "Opaque dataset ID (ds_...)."},
                    "sql": {
                        "type": "string",
                        "description": "Single-statement read-only DuckDB SELECT / WITH query reading raw_<sheet> tables.",
                    },
                    "output_name": {
                        "type": "string",
                        "default": "export.xlsx",
                        "description": "Suggested download filename ending in .xlsx.",
                    },
                    "sheet_spec": {
                        "type": "object",
                        "description": "Optional worksheet formatting metadata (e.g. sheet_name).",
                    },
                },
                "required": ["dataset_id", "sql"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="xlsx_run_pipeline",
            description=(
                "Execute a DuckDB SQL transformation pipeline in test_dummy or stage_real mode. "
                "Stages locally without writing to production DB (human approves commit in the T3 panel)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "dataset_id": {"type": "string", "description": "Opaque dataset ID (ds_...)."},
                    "duckdb_sql": {
                        "type": "string",
                        "description": "Single-statement DuckDB SELECT / WITH SQL reading raw_<sheet> tables.",
                    },
                    "target_connection": {
                        "type": "string",
                        "description": (
                            "Target DB connection name. Call db_list_connections first to discover the available connection names."
                        ),
                    },
                    "target_table": {"type": "string", "description": "Target DB table name."},
                    "write_mode": {
                        "type": "string",
                        "enum": ["insert", "upsert"],
                        "default": "insert",
                    },
                    "exec_mode": {
                        "type": "string",
                        "enum": ["test_dummy", "stage_real"],
                        "default": "test_dummy",
                    },
                    "l2_extract_spec": {
                        "type": "object",
                        "description": "Optional Phase 2 L2 Q-LLM cascade extraction spec (rejected on L1).",
                        "properties": {
                            "source_table": {"type": "string"},
                            "source_column": {"type": "string"},
                            "target_columns": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 1,
                            },
                            "row_id_column": {"type": "string", "default": "row_id"},
                        },
                        "required": ["source_table", "source_column", "target_columns"],
                        "additionalProperties": False,
                    },
                },
                "required": ["dataset_id", "duckdb_sql", "target_connection", "target_table"],
                "additionalProperties": False,
            },
        ),
    ]


def _strip_forbidden_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _strip_forbidden_keys(v)
            for k, v in value.items()
            if k not in _FORBIDDEN_OUTPUT_KEYS
        }
    if isinstance(value, list):
        return [_strip_forbidden_keys(item) for item in value]
    return value


def sanitize_tool_result(tool_name: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce Slice 1 FR-2 canonical output whitelist per tool (zero URLs/paths/raw rows)."""
    if tool_name == "db_list_connections":
        connections = [
            {
                "name": item.get("name"),
                "dialect": item.get("dialect"),
                "hasWriteCredential": bool(item.get("hasWriteCredential", False)),
            }
            for item in (payload.get("connections") or [])
            if isinstance(item, Mapping)
        ]
        return _strip_forbidden_keys({"connections": connections, "count": len(connections)})

    if tool_name == "db_schema":
        cleaned_tables = []
        for tbl in payload.get("tables", []):
            if isinstance(tbl, Mapping):
                cleaned_tables.append(_strip_forbidden_keys(dict(tbl)))
        return {
            "connection": payload.get("connection"),
            "dialect": payload.get("dialect"),
            "tables": cleaned_tables,
        }

    if tool_name == "db_browse":
        return {
            "browseId": payload.get("browseId"),
            "rowCount": int(payload.get("rowCount", 0)),
            "columns": list(payload.get("columns", [])),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "db_query_masked":
        rows = list(payload.get("rows", []))[:30]
        return {
            "connection": payload.get("connection"),
            "columns": list(payload.get("columns", [])),
            "rows": [_strip_forbidden_keys(r) for r in rows],
            "rowCount": min(int(payload.get("rowCount", len(rows))), 30),
            "truncated": bool(payload.get("truncated", False)),
            "maskedColumns": dict(payload.get("maskedColumns", {})),
            "hitSummary": dict(payload.get("hitSummary", {})),
            "recordId": payload.get("recordId"),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "db_export_xlsx":
        return {
            "ok": bool(payload.get("ok", True)),
            "exportId": payload.get("exportId"),
            "rowCount": int(payload.get("rowCount", 0)),
            "columns": list(payload.get("columns", [])),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "xlsx_inspect_dummy":
        mode = payload.get("mode", "L1")
        samples = list(payload.get("maskedRemarkSamples", [])) if mode == "L2" else []
        return {
            "sheets": _strip_forbidden_keys(list(payload.get("sheets", []))),
            "dummyRows": _strip_forbidden_keys(dict(payload.get("dummyRows", {}))),
            "maskedRemarkSamples": _strip_forbidden_keys(samples[:5]),
            "mode": mode,
        }

    if tool_name == "xlsx_browse":
        return {
            "browseId": payload.get("browseId"),
            "datasetId": payload.get("datasetId"),
            "rowCount": int(payload.get("rowCount", 0)),
            "columns": list(payload.get("columns", [])),
            "truncated": bool(payload.get("truncated", False)),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "xlsx_query_masked":
        rows = list(payload.get("rows", []))[:30]
        return {
            "datasetId": payload.get("datasetId"),
            "columns": list(payload.get("columns", [])),
            "rows": [_strip_forbidden_keys(r) for r in rows],
            "rowCount": min(int(payload.get("rowCount", len(rows))), 30),
            "truncated": bool(payload.get("truncated", False)),
            "maskedColumns": dict(payload.get("maskedColumns", {})),
            "hitSummary": dict(payload.get("hitSummary", {})),
            "recordId": payload.get("recordId"),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "xlsx_export_xlsx":
        return {
            "ok": bool(payload.get("ok", True)),
            "exportId": payload.get("exportId"),
            "datasetId": payload.get("datasetId"),
            "outputName": payload.get("outputName"),
            "sheetName": payload.get("sheetName"),
            "rowCount": int(payload.get("rowCount", 0)),
            "columns": list(payload.get("columns", [])),
            "durationMs": payload.get("durationMs", 0),
        }

    if tool_name == "xlsx_run_pipeline":
        raw_stats = payload.get("stats") or {}
        stats = {
            "totalRows": int(raw_stats.get("totalRows", 0)),
            "insertCount": int(raw_stats.get("insertCount", 0)),
            "updateCount": int(raw_stats.get("updateCount", 0)),
            "regexHitRate": float(raw_stats.get("regexHitRate", 0.0)),
            "qllmCalls": int(raw_stats.get("qllmCalls", 0)),
        }
        clusters = [
            _strip_forbidden_keys(dict(c))
            for c in (payload.get("sdcErrorClusters") or [])
            if isinstance(c, Mapping)
        ]
        return {
            "stagingId": payload.get("stagingId"),
            "stagingHash": payload.get("stagingHash"),
            "stats": stats,
            "sdcErrorClusters": clusters,
        }

    raise ValueError(f"Unsupported MCP tool name: {tool_name!r}")


class DaemonBridgeClient:
    """Discovery-only loopback HTTP client talking to host-owned safe-data-daemon via bridge_token."""

    def __init__(
        self,
        *,
        data_dir: Path | str | None = None,
        agent: str = "mcp",
        health_timeout: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
        tool_timeout: float = DEFAULT_TOOL_TIMEOUT_SECONDS,
    ) -> None:
        self.data_dir = Path(data_dir).expanduser() if data_dir is not None else resolve_default_data_dir()
        self.agent = agent.strip() or "mcp"
        self.health_timeout = float(health_timeout)
        self.tool_timeout = float(tool_timeout)
        self._cached_runtime: RuntimeInfo | None = None

    @property
    def runtime_file(self) -> Path:
        return self.data_dir / "runtime.json"

    def _read_and_validate_runtime(self) -> RuntimeInfo:
        info = read_runtime_info(self.runtime_file)
        if info is None:
            raise BridgeDaemonUnavailableError(
                "safe-data-daemon is not running (missing or unreadable runtime.json). "
                "Start it outside the ACP process tree via T3 Server or `safe-data-daemon start`."
            )
        if info.host != LOOPBACK_HOST:
            raise BridgeDaemonUnavailableError(
                f"Refusing non-loopback daemon host '{info.host}'; expected '{LOOPBACK_HOST}'."
            )
        return info

    async def discover_and_probe(self, *, force_refresh: bool = False) -> RuntimeInfo:
        """Discover runtime.json and probe /health using bridge_token (never spawns a daemon)."""
        info = self._cached_runtime
        if info is None or force_refresh:
            info = self._read_and_validate_runtime()

        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=self.health_timeout,
        ) as client:
            try:
                resp = await client.get(
                    f"{info.base_url}/health",
                    headers={"Authorization": f"Bearer {info.bridge_token}"},
                )
            except (httpx.HTTPError, OSError) as exc:
                if not force_refresh:
                    # runtime.json may have rotated after daemon restart; re-read once.
                    self._cached_runtime = None
                    return await self.discover_and_validate_once()
                logger.warning("safe-data-daemon health probe failed: %s", exc)
                raise BridgeDaemonUnavailableError(
                    "safe-data-daemon health probe failed; check local daemon status."
                ) from exc

        if resp.is_redirect or resp.status_code != 200:
            if not force_refresh:
                self._cached_runtime = None
                return await self.discover_and_validate_once()
            raise BridgeDaemonUnavailableError(
                f"safe-data-daemon health probe returned HTTP {resp.status_code}."
            )

        self._cached_runtime = info
        return info

    async def discover_and_validate_once(self) -> RuntimeInfo:
        info = self._read_and_validate_runtime()
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=self.health_timeout,
        ) as client:
            try:
                resp = await client.get(
                    f"{info.base_url}/health",
                    headers={"Authorization": f"Bearer {info.bridge_token}"},
                )
            except (httpx.HTTPError, OSError) as exc:
                logger.warning("safe-data-daemon is unreachable: %s", exc)
                raise BridgeDaemonUnavailableError(
                    "safe-data-daemon is unreachable. Start it via T3 Server or `safe-data-daemon start`."
                ) from exc
        if resp.is_redirect or resp.status_code != 200:
            raise BridgeDaemonUnavailableError(
                f"safe-data-daemon health check failed (HTTP {resp.status_code})."
            )
        self._cached_runtime = info
        return info

    async def call_tool(self, tool_name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Forward one of the canonical tools to /bridge/tools/<name> with bridge_token."""
        if tool_name not in CANONICAL_TOOL_NAMES:
            raise ValueError("Requested tool is not permitted by safe-data-mcp-bridge.")

        info = await self.discover_and_probe()
        body = dict(arguments or {})
        if tool_name in {
            "db_browse",
            "db_query_masked",
            "db_export_xlsx",
            "xlsx_browse",
            "xlsx_query_masked",
            "xlsx_export_xlsx",
            "xlsx_run_pipeline",
        }:
            body.setdefault("agent", self.agent)

        url = f"{info.base_url}/bridge/tools/{tool_name}"
        headers = {"Authorization": f"Bearer {info.bridge_token}"}

        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=self.tool_timeout,
        ) as client:
            try:
                resp = await client.post(url, json=body, headers=headers)
            except (httpx.HTTPError, OSError):
                # Re-discover once in case daemon restarted on a new port while idle.
                info = await self.discover_and_probe(force_refresh=True)
                url = f"{info.base_url}/bridge/tools/{tool_name}"
                headers = {"Authorization": f"Bearer {info.bridge_token}"}
                try:
                    resp = await client.post(url, json=body, headers=headers)
                except (httpx.HTTPError, OSError) as exc:
                    logger.warning("Failed calling safe-data-daemon tool %s: %s", tool_name, exc)
                    raise BridgeDaemonUnavailableError(
                        "Failed calling safe-data-daemon; check local daemon status."
                    ) from exc

        if resp.is_redirect:
            raise BridgeHttpError(
                resp.status_code,
                f"Refused HTTP redirect ({resp.status_code}) on loopback bridge request",
                code="REDIRECT_REJECTED",
            )

        if resp.status_code >= 400:
            detail_msg = f"HTTP {resp.status_code}"
            err_code = "DAEMON_ERROR"
            try:
                err_json = resp.json()
                detail = err_json.get("detail", err_json)
                if isinstance(detail, dict):
                    err_code = str(detail.get("code") or err_code)
                    detail_msg = str(detail.get("message") or detail)
                else:
                    detail_msg = str(detail)
            except ValueError:
                detail_msg = resp.text or detail_msg
            raise BridgeHttpError(resp.status_code, detail_msg, code=err_code)

        raw_payload = resp.json()
        if not isinstance(raw_payload, Mapping):
            raise BridgeHttpError(502, "Daemon returned non-object JSON payload", code="INVALID_PAYLOAD")
        return sanitize_tool_result(tool_name, raw_payload)


_SAFE_MCP_ERROR_TEMPLATES: dict[str, str] = {
    "DAEMON_UNAVAILABLE": "safe-data-daemon is unavailable. Start it via T3 Server or `safe-data-daemon start`.",
    "INVALID_TOOL": "Requested tool is not permitted by safe-data-mcp-bridge.",
    "CONNECTION_NOT_FOUND": "Requested database connection is not configured in safe-data-daemon. Call db_list_connections first to inspect configured connection names.",
    "NO_CONNECTIONS_CONFIGURED": "No database connections are configured in safe-data-daemon. Configure read-only connections in connections.local.yaml and reload the daemon.",
    "SQL_VALIDATION_ERROR": "SQL query rejected by read-only safety validator.",
    "SQL_VALIDATION_FAILED": "SQL query rejected by read-only safety validator.",
    "SQL_EXECUTION_FAILED": "SQL query execution failed safely; check syntax and column names.",
    "INVALID_QUERY": "SQL query rejected by read-only safety validator.",
    "L1_POLICY_VIOLATION": "Operation blocked by L1 privacy policy; upgrade dataset to L2 in the SafeData panel to enable semantic extraction.",
    "GUARD_UNAVAILABLE": "Local PII Guard model is unavailable; operation failed closed.",
    "L2_FAIL_CLOSED": "L2 extraction failed closed; check local Guard/QLLM status in the SafeData panel.",
    "L2_EXTRACT_FAILED": "L2 extraction failed closed; check local daemon logs.",
    "INGEST_LIMIT_EXCEEDED": "Input exceeded SafeData ingest size or row limits.",
    "INGEST_FAILED": "Spreadsheet ingest failed; check file format and local daemon logs.",
    "DATASET_NOT_FOUND": "Requested dataset was not found in SafeData vault.",
    "DATASET_DUCKDB_MISSING": "Dataset working database is unavailable; re-upload the spreadsheet.",
    "SHEET_NOT_FOUND": "Requested worksheet was not found in dataset.",
    "STAGING_NOT_FOUND": "Requested staging snapshot was not found.",
    "STAGING_HASH_MISMATCH": "Staging snapshot integrity check failed; re-run pipeline before committing.",
    "STAGING_STATE_CONFLICT": "Staging snapshot state conflict; operation cannot proceed.",
    "STAGING_DIFF_UNAVAILABLE": "Staging snapshot diff is unavailable; inspect local daemon logs.",
    "WRITE_CREDENTIAL_NOT_CONFIGURED": "Target database connection has no write credentials configured.",
    "NON_TRANSACTIONAL_ENGINE": "Target table does not support transactional atomic commits.",
    "COMMIT_EXECUTION_ERROR": "Atomic staging commit failed and was rolled back; check local daemon logs.",
    "PIPELINE_EXECUTION_ERROR": "SafeData DuckDB pipeline execution failed; check SQL syntax and column names.",
    "SDC_SUPPRESSED": "Query result suppressed by statistical disclosure control (SDC).",
    "RECORD_NOT_FOUND": "Requested audit record was not found.",
    "EXPORT_NOT_FOUND": "Requested export was not found.",
    "BROWSE_VIEW_NOT_FOUND": "Requested browse view was not found or expired.",
    "REDIRECT_REJECTED": "Rejected unexpected HTTP redirect from local daemon.",
    "INVALID_PAYLOAD": "Local daemon returned an invalid response payload.",
    "UNAUTHORIZED": "Local daemon rejected bridge authentication; restart the daemon or re-probe runtime.",
    "VALIDATION_ERROR": "Invalid tool arguments supplied to safe-data-daemon.",
    "UNSUPPORTED_FORMAT": "Unsupported file format; only .xlsx workbooks are accepted.",
}


def _format_safe_mcp_error(exc: Exception) -> tuple[str, str]:
    """Map bridge exceptions strictly to compile-time safe templates (zero raw paths, URLs, or exception text)."""
    if isinstance(exc, BridgeDaemonUnavailableError):
        return "DAEMON_UNAVAILABLE", _SAFE_MCP_ERROR_TEMPLATES["DAEMON_UNAVAILABLE"]
    if isinstance(exc, ValueError):
        return "INVALID_TOOL", _SAFE_MCP_ERROR_TEMPLATES["INVALID_TOOL"]
    if isinstance(exc, BridgeHttpError):
        raw_code = str(getattr(exc, "code", "") or "").strip()
        normalized = re.sub(r"[^A-Za-z0-9_]+", "_", raw_code).strip("_").upper()
        if normalized in _SAFE_MCP_ERROR_TEMPLATES:
            return normalized, _SAFE_MCP_ERROR_TEMPLATES[normalized]
        if exc.status_code in (401, 403):
            return "UNAUTHORIZED", _SAFE_MCP_ERROR_TEMPLATES["UNAUTHORIZED"]
        if exc.status_code == 422:
            return "VALIDATION_ERROR", _SAFE_MCP_ERROR_TEMPLATES["VALIDATION_ERROR"]
        return (
            "DAEMON_ERROR",
            "SafeData daemon rejected the request; check local daemon logs.",
        )
    return (
        "BRIDGE_INTERNAL_ERROR",
        "Internal bridge error while executing tool; check local daemon logs.",
    )


def create_mcp_server(client: DaemonBridgeClient) -> Server[Any]:
    """Build the stateless lowlevel MCP Server exposing exactly the 6 Slice 1 tools."""
    tools = build_tool_definitions()

    async def _on_list_tools(
        _ctx: Any,
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def _on_call_tool(
        _ctx: Any,
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        tool_name = params.name
        arguments = dict(params.arguments or {})
        try:
            result = await client.call_tool(tool_name, arguments)
            text = json.dumps(result, ensure_ascii=False)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=text)],
                is_error=False,
            )
        except (BridgeDaemonUnavailableError, BridgeHttpError, ValueError) as exc:
            err_code, safe_message = _format_safe_mcp_error(exc)
            logger.warning("MCP tool %s failed (%s): %s", tool_name, err_code, exc)
            err_payload = {
                "error": err_code,
                "message": safe_message,
            }
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(err_payload, ensure_ascii=False))],
                is_error=True,
            )
        except Exception:
            logger.exception("Unexpected error handling MCP tool %s", tool_name)
            err_payload = {
                "error": "BRIDGE_INTERNAL_ERROR",
                "message": "Internal bridge error while executing tool; check local daemon logs.",
            }
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(err_payload, ensure_ascii=False))],
                is_error=True,
            )

    return Server(
        "safe-data-mcp-bridge",
        version=__version__,
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )


async def run_stdio_bridge(
    *,
    data_dir: Path | str | None = None,
    agent: str = "mcp",
) -> None:
    """Run the stateless MCP stdio loop against a host-owned safe-data-daemon."""
    client = DaemonBridgeClient(data_dir=data_dir, agent=agent)
    server = create_mcp_server(client)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safe-data-mcp-bridge",
        description="Stateless stdio MCP bridge for safe-data-daemon (discovery-only)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override OS-native safe-data-daemon data directory (defaults to SAFE_DATA_DAEMON_HOME or OS path)",
    )
    parser.add_argument(
        "--agent",
        default=os.environ.get("SAFE_DATA_AGENT") or "mcp",
        help="Agent label recorded in daemon audit trail (e.g. zcode, agy, codex)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    ensure_utf8_stdio()
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    asyncio.run(run_stdio_bridge(data_dir=args.data_dir, agent=args.agent))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
