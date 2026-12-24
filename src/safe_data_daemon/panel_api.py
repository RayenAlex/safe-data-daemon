"""FastAPI Panel & Bridge routers enforcing split auth and GET/POST-only routes."""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import threading
import urllib.parse
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

import duckdb
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from python_multipart.multipart import MultipartParser, parse_options_header

from . import __version__
from .audit_store import (
    AuditDetectionEntry,
    AuditPolicyError,
    AuditRecord,
    FlowStep,
    validate_placeholder_token,
)
from .config import (
    ConnectionTestRequest,
    ConnectionUpsertRequest,
    classify_token,
    utc_now_iso,
)
from .db_service import (
    HARD_BROWSE_MAX_ROWS,
    MAX_MASKED_QUERY_ROWS,
    CommitExecutionError,
    ConnectionNotFoundError,
    DbService,
    DbServiceError,
    NonTransactionalEngineError,
    SqlValidationError as DbSqlValidationError,
    StagingHashMismatchError as DbStagingHashMismatchError,
    StagingNotFoundError,
    WriteCredentialNotConfiguredError,
    _RE_NUMERIC_CN_PHONE,
    _SENSITIVITY_PRIORITY,
    _bucket_amount,
    _collect_known_base_columns,
    _infer_alias_strategies_from_sql,
    _infer_positional_strategies_from_sql,
    _is_masking_strategy,
    _luhn_valid,
    _merge_strategies,
    _sanitize_audit_column_name,
    _sanitize_audit_columns,
    _sanitize_export_filename,
    _sanitize_output_columns,
    _strategy_priority,
    detect_sensitive_column_kind,
    sanitize_sql_for_audit,
    validate_masked_query_predicates,
)
from .engine.duckdb_runner import (
    DatasetIngestResult,
    DuckDBRunner,
    EngineError,
    IngestLimitError,
    IngestLimits,
    L1PolicyViolationError,
    L2ExtractSpec,
    L2FailClosedError,
    PipelineExecutionError,
    PipelineResult,
    PipelineStats,
    SqlValidationError as EngineSqlValidationError,
    UnsupportedFormatError,
    quote_ident,
    validate_and_normalize_sql,
)
from .engine.l2_extract_worker import (
    L2DedupCache,
    L2ExtractError,
    L2ExtractWorker,
    PromptInjectionBlockedError,
)
from .engine.sdc_reporter import ColumnConstraint
from .masking import (
    AstrLinkGuardRunner,
    DatasetKnownIndex,
    GuardUnavailableError,
    MaskingPipeline,
)
from .state import (
    DaemonState,
    DatasetRecord,
    ExportRecord,
    StagingHashMismatchError,
    StagingRecord,
    StagingStateConflictError,
    new_dataset_id,
    new_record_id,
)

SELF_AUTHENTICATED = True

_UPLOAD_CHUNK_BYTES = 1024 * 1024
_EXPORT_STREAM_CHUNK_BYTES = 64 * 1024
_RE_HEX_ID = re.compile(r"^[a-z]{2,4}_[a-f0-9]{8,32}$")
_STRONG_SENSITIVE_KINDS: frozenset[str] = frozenset(
    {
        "SECRET",
        "ID_CARD",
        "IDENTIFIER",
        "BANK_CARD",
        "ACCOUNT",
        "PHONE",
        "EMAIL",
        "ORG",
        "PERSON",
        "ADDRESS",
    }
)


def _resolve_dataset_column_kind(
    col_name: str,
    raw_kind: str,
    *,
    in_sensitive_set: bool = False,
) -> str | None:
    """Merge ingest column sensitivity with header heuristics so strong sensitive kinds override old REMARK profiles."""
    raw_upper = raw_kind.strip().upper()
    auto_kind = detect_sensitive_column_kind(col_name)
    if raw_upper == "SECRET" or auto_kind == "SECRET":
        return "SECRET"
    if auto_kind in _STRONG_SENSITIVE_KINDS and (not raw_upper or raw_upper in {"REMARK", "SENSITIVE"}):
        return auto_kind
    if raw_upper and auto_kind:
        return (
            auto_kind
            if _SENSITIVITY_PRIORITY.get(auto_kind, 0) > _SENSITIVITY_PRIORITY.get(raw_upper, 0)
            else raw_upper
        )
    if raw_upper:
        return raw_upper
    if auto_kind:
        return auto_kind
    if in_sensitive_set:
        return "SENSITIVE"
    return None


def _build_dataset_sql_context(
    ds: DatasetRecord,
) -> tuple[dict[str, list[str]], dict[str, dict[str, dict[str, str]]], set[str]]:
    base_table_schemas: dict[str, list[str]] = {}
    table_col_strategies: dict[str, dict[str, dict[str, str]]] = {}
    known_base_cols: set[str] = {"row_id"}
    for s_meta in ds.sheets:
        tname = str(s_meta.get("tableName") or "").strip()
        s_cols: list[str] = ["row_id"]
        sensitive_set = set(ds.sensitive_columns.get(tname, []))
        tbl_strat_map: dict[str, dict[str, str]] = {}
        for c_meta in s_meta.get("columns", []):
            cname = str(c_meta.get("name") or "").strip()
            if not cname:
                continue
            s_cols.append(cname)
            known_base_cols.add(cname)
            raw_kind = str(c_meta.get("sensitivity") or "")
            eff_kind = _resolve_dataset_column_kind(
                cname,
                raw_kind,
                in_sensitive_set=(cname in sensitive_set),
            )
            if eff_kind is not None:
                if eff_kind == "AMOUNT":
                    strategy = "range"
                elif eff_kind == "REMARK":
                    strategy = "remark"
                else:
                    strategy = "pseudonym"
                tbl_strat_map[cname.lower()] = {
                    "kind": eff_kind,
                    "strategy": strategy,
                    "detector": f"dataset_column:{eff_kind}",
                }
        if tname:
            tlow = tname.lower()
            base_table_schemas[tlow] = s_cols
            table_col_strategies[tlow] = tbl_strat_map
    return base_table_schemas, table_col_strategies, known_base_cols


_RE_PREVIEW_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("PHONE", "static_rule", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "ID_CARD",
        "static_rule",
        re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    ),
    ("EMAIL", "static_rule", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("ACCOUNT", "static_rule", re.compile(r"(?<!\d)(?:62\d{14,17}|4\d{15}|5[1-5]\d{14})(?!\d)")),
    (
        "AMOUNT",
        "amount",
        re.compile(
            r"(?:[￥¥$]\s*\d[\d,]*(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:万|亿|万元|亿元)|[一二三四五六七八九十百千万亿两]+万[一二三四五六七八九十零]*)"
        ),
    ),
)


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class DatasetPolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tier: Literal["L1", "L2"] | None = None
    sensitive_columns: dict[str, list[str]] | None = None
    allowlist: list[str] | None = None
    allow: list[str] | None = None
    custom_terms: list[dict[str, Any]] | None = None


class RecordRevealRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=8, max_length=128)


class RecordAllowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=8, max_length=128)
    allowed: bool = True


class InterceptAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(default="protected_spreadsheet_intercepted", max_length=200)
    surface: str = Field(default="composer", max_length=64)
    agent: str = Field(default="t3", min_length=1, max_length=64)


class ApproveCommitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    staging_hash: str = Field(..., min_length=16, max_length=128, alias="staging_hash")
    commit_id: str | None = Field(default=None, alias="commit_id")

    @model_validator(mode="before")
    @classmethod
    def _accept_camel_case(cls, data: Any) -> Any:
        if isinstance(data, dict):
            normalized = dict(data)
            if "stagingHash" in normalized and "staging_hash" not in normalized:
                normalized["staging_hash"] = normalized.pop("stagingHash")
            if "commitId" in normalized and "commit_id" not in normalized:
                normalized["commit_id"] = normalized.pop("commitId")
            return normalized
        return data


class DbListConnectionsToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DbSchemaToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection: str = Field(..., min_length=1, max_length=128)
    table: str | None = None


class DbBrowseToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection: str = Field(..., min_length=1, max_length=128)
    sql: str = Field(..., min_length=1)
    max_rows: int = Field(default=500, ge=1, le=5000)
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class DbQueryMaskedToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection: str = Field(..., min_length=1, max_length=128)
    sql: str = Field(..., min_length=1)
    limit: int = Field(default=30, ge=1)
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class DbExportXlsxToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection: str = Field(..., min_length=1, max_length=128)
    sql: str = Field(..., min_length=1)
    output_name: str = Field(default="export.xlsx", min_length=1, max_length=255)
    sheet_spec: dict[str, Any] | None = None
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class XlsxInspectDummyToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(..., min_length=4, max_length=64)
    sheet: str | None = None
    include_masked_text_samples: int = Field(default=0, ge=0, le=5)


class XlsxBrowseToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(..., min_length=4, max_length=64)
    sql: str = Field(..., min_length=1)
    max_rows: int = Field(default=500, ge=1, le=5000)
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class XlsxQueryMaskedToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(..., min_length=4, max_length=64)
    sql: str = Field(..., min_length=1)
    limit: int = Field(default=30, ge=1)
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class XlsxExportXlsxToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(..., min_length=4, max_length=64)
    sql: str = Field(..., min_length=1)
    output_name: str = Field(default="export.xlsx", min_length=1, max_length=255)
    sheet_spec: dict[str, Any] | None = None
    agent: str = Field(default="mcp", min_length=1, max_length=64)


class L2ExtractSpecInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_table: str = Field(..., min_length=1)
    source_column: str = Field(..., min_length=1)
    target_columns: list[str] = Field(..., min_length=1)
    row_id_column: str = Field(default="row_id", min_length=1)


class XlsxRunPipelineToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(..., min_length=4, max_length=64)
    duckdb_sql: str = Field(..., min_length=1)
    target_connection: str = Field(..., min_length=1, max_length=128)
    target_table: str = Field(..., min_length=1, max_length=128)
    write_mode: Literal["insert", "upsert"] = "insert"
    exec_mode: Literal["test_dummy", "stage_real"] = "test_dummy"
    l2_extract_spec: L2ExtractSpecInput | None = None
    agent: str = Field(default="mcp", min_length=1, max_length=64)


# ---------------------------------------------------------------------------
# Internal Helpers & Auth Dependencies
# ---------------------------------------------------------------------------

# Serializes the first build of a DbService; see _get_db_service.
_DB_SERVICE_INIT_LOCK = threading.Lock()


def _get_daemon_state(request: Request) -> DaemonState:
    daemon_state: DaemonState | None = getattr(request.app.state, "daemon", None)
    if daemon_state is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Daemon state is not initialized",
        )
    return daemon_state


def _extract_bearer(request: Request) -> str | None:
    auth_header = request.headers.get("authorization")
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def _require_role(request: Request, allowed: tuple[Literal["panel", "bridge"], ...]) -> Literal["panel", "bridge"]:
    state = _get_daemon_state(request)
    if state.runtime_info is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Daemon runtime tokens are not configured",
        )
    token = _extract_bearer(request)
    role = classify_token(token, state.runtime_info)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if role not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Token role '{role}' is not permitted on this endpoint",
        )
    request.state.auth_role = role
    return role


def _default_require_panel_auth(request: Request) -> Literal["panel", "bridge"]:
    return _require_role(request, ("panel",))


def _default_require_bridge_auth(request: Request) -> Literal["panel", "bridge"]:
    return _require_role(request, ("bridge",))


def _default_require_any_auth(request: Request) -> Literal["panel", "bridge"]:
    return _require_role(request, ("panel", "bridge"))


def _get_masking_pipeline(request: Request) -> MaskingPipeline:
    existing: MaskingPipeline | None = getattr(request.app.state, "masking_pipeline", None)
    if existing is not None:
        return existing
    state = _get_daemon_state(request)
    rules = state.config.masking_rules
    guard_runner: AstrLinkGuardRunner | None = getattr(request.app.state, "guard_runner", None)
    if guard_runner is None:
        guard_runner = AstrLinkGuardRunner(
            models_dir=state.config.models_dir,
            disk_cache_path=state.config.vault_cache_dir / "guard_cache.json",
            min_score=rules.guard_min_score,
            floor_score=rules.guard_floor_score,
            idle_unload_seconds=rules.guard_idle_unload_seconds,
        )
        request.app.state.guard_runner = guard_runner
    pipeline = MaskingPipeline(
        vault=state.vault,
        guard=guard_runner,
        allowlist=rules.allowlist,
    )
    request.app.state.masking_pipeline = pipeline
    return pipeline


def _get_l2_worker(request: Request) -> L2ExtractWorker:
    existing: L2ExtractWorker | None = getattr(request.app.state, "l2_extract_worker", None)
    if existing is not None:
        return existing
    state = _get_daemon_state(request)
    pipeline = _get_masking_pipeline(request)
    dedup_cache: L2DedupCache | None = getattr(request.app.state, "l2_dedup_cache", None)
    if dedup_cache is None:
        dedup_cache = L2DedupCache()
        request.app.state.l2_dedup_cache = dedup_cache
    worker = L2ExtractWorker(
        pipeline,
        qllm_backend=state.config.qllm_backends.get_backend(),
        dedup_cache=dedup_cache,
        qllm_requester=getattr(request.app.state, "qllm_requester", None),
    )
    request.app.state.l2_extract_worker = worker
    return worker


def _ensure_dataset_index(
    request: Request,
    ds: DatasetRecord,
    *,
    rebuild: bool = False,
) -> DatasetKnownIndex:
    """Build or retrieve Track-1 DatasetKnownIndex (>= 2 Han chars + ORG aliases) for a dataset."""
    state = _get_daemon_state(request)
    pipeline = _get_masking_pipeline(request)
    if not rebuild:
        existing = pipeline.get_dataset_index(ds.dataset_id)
        if existing is not None:
            return existing

    allow = set(state.config.masking_rules.allowlist) | set(ds.allowlist) | state.list_allowed_terms()
    idx = DatasetKnownIndex(allowlist=allow)

    for term_rule in state.config.masking_rules.custom_terms:
        idx.add_term(
            term_rule.term,
            kind=term_rule.kind,
            detector="custom_term",
            derive_org=(term_rule.kind == "ORG"),
        )
        for alias in term_rule.aliases:
            idx.add_term(alias, kind="ORG_ALIAS" if term_rule.kind == "ORG" else term_rule.kind, detector="org_alias", derive_org=False)

    for custom in ds.custom_terms:
        term = str(custom.get("term") or "").strip()
        kind = str(custom.get("kind") or "ORG").strip().upper()
        if term:
            idx.add_term(term, kind=kind, detector="custom_term", derive_org=(kind == "ORG"))
        for alias in custom.get("aliases") or ():
            alias_s = str(alias).strip()
            if alias_s:
                idx.add_term(alias_s, kind="ORG_ALIAS" if kind == "ORG" else kind, detector="org_alias", derive_org=False)

    if ds.duckdb_path.is_file():
        conn = duckdb.connect(str(ds.duckdb_path), read_only=True)
        try:
            for s_meta in ds.sheets:
                table_name = str(s_meta.get("tableName") or "")
                if not table_name:
                    continue
                sens_names = ds.sensitive_columns.get(table_name, [])
                col_kinds: dict[str, str] = {}
                for col_info in s_meta.get("columns", []):
                    cname = str(col_info.get("name") or "")
                    ckind = str(col_info.get("sensitivity") or "")
                    if cname in sens_names or ckind in {"PERSON", "ORG", "ORG_ALIAS"}:
                        resolved_kind = ckind or detect_sensitive_column_kind(cname) or ""
                        if resolved_kind in {"PERSON", "ORG", "ORG_ALIAS"}:
                            col_kinds[cname] = resolved_kind
                for cname in sens_names:
                    if cname not in col_kinds:
                        resolved_kind = detect_sensitive_column_kind(cname) or ""
                        if resolved_kind in {"PERSON", "ORG", "ORG_ALIAS"}:
                            col_kinds[cname] = resolved_kind
                if not col_kinds:
                    continue
                select_cols = ", ".join(quote_ident(c) for c in col_kinds)
                cur = conn.execute(f"SELECT {select_cols} FROM {quote_ident(table_name)}")
                col_list = list(col_kinds.keys())
                rows_dicts = [dict(zip(col_list, r)) for r in cur.fetchall()]
                idx.add_terms_from_rows(rows_dicts, col_kinds)
        except duckdb.Error:
            pass
        finally:
            conn.close()

    pipeline.register_dataset_index(ds.dataset_id, idx)
    return idx


def _get_db_service(request: Request) -> DbService:
    pipeline = _get_masking_pipeline(request)
    existing: DbService | None = getattr(request.app.state, "db_service", None)
    if existing is None:
        # First requests can arrive together (create_app makes the service up front; an app that only mounts
        # this router does not). A second service would bring its own connection table and its own lock over
        # connections.local.yaml, so every request has to leave with the first one's.
        with _DB_SERVICE_INIT_LOCK:
            existing = getattr(request.app.state, "db_service", None)
            if existing is None:
                existing = DbService(state=_get_daemon_state(request))
                request.app.state.db_service = existing
    if existing._masking_pipeline is None:
        existing._masking_pipeline = pipeline
    return existing


def _get_duckdb_runner(request: Request) -> DuckDBRunner:
    existing: DuckDBRunner | None = getattr(request.app.state, "duckdb_runner", None)
    if existing is not None:
        return existing
    state = _get_daemon_state(request)
    x_cfg = state.config.masking_rules.xlsx_limits
    limits = IngestLimits(
        max_file_size_bytes=x_cfg.max_file_size_bytes,
        max_uncompressed_bytes=x_cfg.max_uncompressed_bytes,
        max_zip_inflation_ratio=x_cfg.max_zip_inflation_ratio,
        max_rows_per_sheet=x_cfg.max_rows,
        max_columns_per_sheet=x_cfg.max_cols,
        max_total_cells=x_cfg.max_cells,
        max_cell_length=x_cfg.max_cell_chars,
    )
    runner = DuckDBRunner(vault_root=state.config.vault_dir, limits=limits)
    request.app.state.duckdb_runner = runner
    return runner


def _get_ingest_cache(request: Request) -> dict[str, DatasetIngestResult]:
    cache: dict[str, DatasetIngestResult] | None = getattr(request.app.state, "dataset_ingest_results", None)
    if cache is None:
        cache = {}
        request.app.state.dataset_ingest_results = cache
    return cache


def _raise_for_db_error(exc: DbServiceError) -> None:
    raise HTTPException(
        status_code=exc.status_code,
        detail={"code": exc.code, "message": exc.message},
    ) from exc


def _raise_for_engine_error(exc: EngineError) -> None:
    if isinstance(exc, UnsupportedFormatError):
        code = status.HTTP_400_BAD_REQUEST
    elif isinstance(exc, IngestLimitError):
        code = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)
    elif isinstance(exc, L1PolicyViolationError):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(exc, L2FailClosedError):
        code = status.HTTP_503_SERVICE_UNAVAILABLE
    elif isinstance(exc, EngineSqlValidationError):
        code = status.HTTP_400_BAD_REQUEST
    else:
        code = status.HTTP_400_BAD_REQUEST
    raise HTTPException(
        status_code=code,
        detail={"code": exc.code, "message": str(exc)},
    ) from exc


def _mask_preview_text(
    text: str,
    *,
    dataset: DatasetRecord,
    state: DaemonState,
    request: Request | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Return masked text + highlight span metadata via 5-layer pipeline (NEVER embeds raw plaintext)."""
    if not text:
        return "", []

    if request is not None:
        pipeline = _get_masking_pipeline(request)
        _ensure_dataset_index(request, dataset)
        effective_allow = set(dataset.allowlist) | state.list_allowed_terms()
        m_res = pipeline.mask_text(
            text,
            dataset_id=dataset.dataset_id,
            allowlist=effective_allow,
            custom_terms=dataset.custom_terms,
            require_guard=False,
        )
        spans = [
            {
                "start": int(h["start"]),
                "end": int(h["end"]),
                "token": str(h["token"]),
                "category": str(h["category"]),
                "detector": str(h["detector"]),
            }
            for h in m_res.hits
        ]
        return m_res.masked, spans

    spans: list[dict[str, Any]] = []
    out_parts: list[str] = []
    pos = 0

    matches: list[tuple[int, int, str, str, str]] = []
    for kind, detector, pattern in _RE_PREVIEW_PATTERNS:
        for m in pattern.finditer(text):
            raw_val = m.group(0)
            if raw_val in dataset.allowlist:
                continue
            matches.append((m.start(), m.end(), kind, detector, raw_val))

    for custom in dataset.custom_terms:
        term = str(custom.get("term") or "").strip()
        kind = str(custom.get("kind") or "ORG").upper()
        if len(term) < 2 or term in dataset.allowlist:
            continue
        start_idx = 0
        while True:
            idx = text.find(term, start_idx)
            if idx == -1:
                break
            matches.append((idx, idx + len(term), kind, "dataset_dict", term))
            start_idx = idx + len(term)

    matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, str, str, str]] = []
    last_end = 0
    for item in matches:
        if item[0] >= last_end:
            selected.append(item)
            last_end = item[1]

    out_cursor = 0
    for start, end, kind, detector, raw_val in selected:
        prefix = text[pos:start]
        out_parts.append(prefix)
        out_cursor += len(prefix)
        token = state.vault.register(kind, raw_val, dataset_id=dataset.dataset_id)
        out_parts.append(token)
        spans.append(
            {
                "start": out_cursor,
                "end": out_cursor + len(token),
                "token": token,
                "category": kind,
                "detector": detector,
            }
        )
        out_cursor += len(token)
        pos = end

    out_parts.append(text[pos:])
    return "".join(out_parts), spans


def _build_constraints_from_schema(schema_payload: dict[str, Any], target_table: str) -> list[ColumnConstraint]:
    constraints: list[ColumnConstraint] = []
    for tbl in schema_payload.get("tables", []):
        if tbl.get("name") != target_table:
            continue
        unique_cols: set[str] = set()
        for idx in tbl.get("indexes", []):
            if idx.get("unique") and not idx.get("primary") and len(idx.get("columns", [])) == 1:
                unique_cols.add(str(idx["columns"][0]))
        for col in tbl.get("columns", []):
            col_type = str(col.get("type") or "VARCHAR")
            max_len: int | None = None
            m = re.search(r"\((\d+)\)", col_type)
            if m and any(k in col_type.upper() for k in ("CHAR", "TEXT", "STR")):
                max_len = int(m.group(1))
            constraints.append(
                ColumnConstraint(
                    name=str(col["name"]),
                    data_type=col_type,
                    nullable=bool(col.get("nullable", True)),
                    max_length=max_len,
                    primary_key=bool(col.get("primaryKey", False)),
                    unique=str(col["name"]) in unique_cols,
                )
            )
    return constraints


def _serialize_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)


def _stream_file_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_EXPORT_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            yield chunk


def _render_browse_html(
    *,
    browse_id: str,
    connection: str,
    sql_summary: str,
    columns: list[str],
    rows: list[list[Any]],
    row_count: int,
    duration_ms: float,
) -> str:
    th_cells = "".join(f"<th>{html.escape(str(c))}</th>" for c in columns)
    tr_rows = []
    for row in rows:
        tds = "".join(f"<td>{html.escape('' if cell is None else str(cell))}</td>" for cell in row)
        tr_rows.append(f"<tr>{tds}</tr>")
    tbody = "\n".join(tr_rows)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Safe Data View · {html.escape(browse_id)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 20px; color: #18181b; background: #fafafa; }}
  .meta {{ margin-bottom: 14px; font-size: 13px; color: #52525b; }}
  .sql {{ font-family: ui-monospace, monospace; font-size: 12px; background: #f4f4f5; padding: 8px 10px; border-radius: 8px; overflow-x: auto; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; font-size: 13px; border: 1px solid #e4e4e7; }}
  th, td {{ border: 1px solid #e4e4e7; padding: 6px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f4f4f5; font-weight: 600; position: sticky; top: 0; }}
  tr:nth-child(even) {{ background: #fcfcfd; }}
</style>
</head>
<body>
  <div class="meta">
    <strong>{html.escape(connection)}</strong> · <code>{html.escape(browse_id)}</code> · {row_count} 行 · {round(duration_ms, 2)} ms（仅本机明文视图，0 字节回传模型）
  </div>
  <pre class="sql">{html.escape(sql_summary)}</pre>
  <table>
    <thead><tr>{th_cells}</tr></thead>
    <tbody>{tbody}</tbody>
  </table>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Panel Router Factory (panel_token protected; GET & POST ONLY)
# ---------------------------------------------------------------------------


def create_panel_router(
    *,
    require_panel_auth: Callable[..., Any] | None = None,
    include_health: bool = False,
) -> APIRouter:
    panel_auth = require_panel_auth or _default_require_panel_auth
    router = APIRouter()

    if include_health:

        @router.get("/health")
        def health_endpoint(
            request: Request,
            role: str = Depends(_default_require_any_auth),
        ) -> dict[str, Any]:
            state = _get_daemon_state(request)
            return {
                "status": "ok",
                "pid": os.getpid(),
                "version": __version__,
                "started_at": state.started_at,
                "role": role,
                **state.health_metrics(),
            }

    # -- Datasets -------------------------------------------------------------

    @router.get("/datasets")
    def list_datasets(
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        items = [
            {
                **ds.to_safe_metadata(),
                "datasetId": ds.dataset_id,
                "mode": ds.tier,
                "totalRows": ds.total_rows,
            }
            for ds in state.list_datasets()
        ]
        return {"datasets": items}

    @router.get("/connections")
    def list_connections(
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        return {"connections": db_service.list_panel_connections()}

    @router.post("/connections")
    def save_connection(
        payload: ConnectionUpsertRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            return db_service.save_connection(payload)
        except DbServiceError as exc:
            _raise_for_db_error(exc)

    @router.post("/connections/test")
    def test_connection(
        payload: ConnectionTestRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            return db_service.test_connection(payload)
        except DbServiceError as exc:
            _raise_for_db_error(exc)

    @router.post("/connections/{name}/delete")
    def delete_connection(
        name: str,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            return db_service.delete_connection(name)
        except DbServiceError as exc:
            _raise_for_db_error(exc)

    @router.post("/datasets")
    async def upload_dataset(
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)
        cache = _get_ingest_cache(request)
        max_bytes = state.config.masking_rules.xlsx_limits.max_file_size_bytes

        # Stream multipart/form-data directly into Vault (0o600) with exact file-byte limit,
        # avoiding Starlette's >1 MiB SpooledTemporaryFile spill outside Vault and rejecting
        # oversized uploads (with or without Content-Length) mid-stream.
        max_body_bytes = max_bytes + 65_536
        content_length_raw = request.headers.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                content_length = -1
            if content_length > max_body_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail={
                        "code": "INGEST_LIMIT_EXCEEDED",
                        "message": f"Uploaded .xlsx exceeds max_file_size_bytes ({max_bytes} bytes)",
                    },
                )

        content_type_header = request.headers.get("content-type", "")
        media_type, ct_options = parse_options_header(content_type_header.encode("latin-1"))
        boundary = ct_options.get(b"boundary")
        if media_type != b"multipart/form-data" or not boundary:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_MULTIPART", "message": "Expected multipart/form-data upload"},
            )

        dataset_id = new_dataset_id()
        state.config.vault_incoming_dir.mkdir(parents=True, exist_ok=True)
        vault_xlsx_path = state.config.vault_incoming_dir / f"{dataset_id}.xlsx"

        original_filename = ""
        file_part_seen = False
        in_file_part = False
        written = 0
        received_total = 0
        current_header_name = bytearray()
        current_header_value = bytearray()
        part_headers: dict[bytes, bytes] = {}
        out_handle: Any = None
        part_error: HTTPException | None = None

        def _flush_header() -> None:
            if current_header_name:
                part_headers[bytes(current_header_name).strip().lower()] = bytes(
                    current_header_value
                ).strip()
                current_header_name.clear()
                current_header_value.clear()

        def _on_part_begin() -> None:
            nonlocal in_file_part
            in_file_part = False
            part_headers.clear()
            current_header_name.clear()
            current_header_value.clear()

        def _on_header_field(data: bytes, start: int, end: int) -> None:
            current_header_name.extend(data[start:end])

        def _on_header_value(data: bytes, start: int, end: int) -> None:
            current_header_value.extend(data[start:end])

        def _on_header_end() -> None:
            _flush_header()

        def _on_headers_finished() -> None:
            nonlocal original_filename, file_part_seen, in_file_part, out_handle, part_error
            _flush_header()
            disposition = part_headers.get(b"content-disposition", b"")
            _, disp_params = parse_options_header(disposition)
            if disp_params.get(b"name") != b"file":
                return
            file_part_seen = True
            raw_fname_bytes = disp_params.get(b"filename")
            if raw_fname_bytes:
                raw_fname = raw_fname_bytes.decode("utf-8", errors="replace").strip()
            else:
                m_ext = re.search(
                    rb"""(?:^|;\s*)filename\*\s*=\s*"?([^";\r\n]+)"?""",
                    disposition,
                    re.IGNORECASE,
                )
                if m_ext:
                    ext_val = m_ext.group(1).decode("latin-1", errors="replace").strip()
                    if ext_val.count("'") >= 2:
                        charset, _lang, encoded_name = ext_val.split("'", 2)
                        try:
                            raw_fname = urllib.parse.unquote(
                                encoded_name,
                                encoding=(charset.strip() or "utf-8"),
                                errors="replace",
                            ).strip()
                        except LookupError:
                            raw_fname = urllib.parse.unquote(encoded_name, encoding="utf-8", errors="replace").strip()
                    else:
                        raw_fname = urllib.parse.unquote(ext_val, encoding="utf-8", errors="replace").strip()
                else:
                    raw_fname = ""
            original_filename = os.path.basename(raw_fname)
            if not original_filename:
                part_error = HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "code": "UNSUPPORTED_FORMAT",
                        "message": "Uploaded file must have a filename ending in .xlsx",
                    },
                )
                return
            ext = Path(original_filename).suffix.lower()
            if ext != ".xlsx":
                part_error = HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "code": "UNSUPPORTED_FORMAT",
                        "message": f"Only .xlsx workbooks are supported in MVP safe ingest (got '{ext or 'none'}')",
                    },
                )
                return
            in_file_part = True
            if os.name == "posix":
                fd = os.open(vault_xlsx_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                out_handle = os.fdopen(fd, "wb")
            else:
                out_handle = vault_xlsx_path.open("wb")

        def _on_part_data(data: bytes, start: int, end: int) -> None:
            nonlocal written
            if not in_file_part or out_handle is None:
                return
            piece = data[start:end]
            written += len(piece)
            if written > max_bytes:
                raise IngestLimitError(
                    f"Uploaded .xlsx exceeds max_file_size_bytes ({max_bytes} bytes)"
                )
            out_handle.write(piece)

        multipart_ended = False

        def _on_part_end() -> None:
            nonlocal in_file_part, out_handle
            in_file_part = False
            if out_handle is not None:
                out_handle.close()
                out_handle = None

        def _on_end() -> None:
            nonlocal multipart_ended
            multipart_ended = True

        parser = MultipartParser(
            boundary,
            {
                "on_part_begin": _on_part_begin,
                "on_header_field": _on_header_field,
                "on_header_value": _on_header_value,
                "on_header_end": _on_header_end,
                "on_headers_finished": _on_headers_finished,
                "on_part_data": _on_part_data,
                "on_part_end": _on_part_end,
                "on_end": _on_end,
            },
        )

        upload_completed = False
        try:
            async for chunk in request.stream():
                if not chunk:
                    continue
                received_total += len(chunk)
                if received_total > max_body_bytes:
                    raise IngestLimitError(
                        f"Uploaded .xlsx exceeds max_file_size_bytes ({max_bytes} bytes)"
                    )
                parser.write(chunk)
                if part_error is not None:
                    raise part_error
            parser.finalize()
            if part_error is not None:
                raise part_error
            if not multipart_ended:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "code": "INVALID_MULTIPART",
                        "message": "Incomplete multipart upload: missing closing boundary",
                    },
                )
            upload_completed = True
        except HTTPException:
            raise
        except IngestLimitError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail={"code": "INGEST_LIMIT_EXCEEDED", "message": str(exc)},
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_MULTIPART", "message": f"Malformed multipart upload: {exc}"},
            ) from exc
        finally:
            if out_handle is not None:
                out_handle.close()
                out_handle = None
            if not upload_completed:
                vault_xlsx_path.unlink(missing_ok=True)

        if not file_part_seen or not vault_xlsx_path.is_file():
            vault_xlsx_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "MISSING_FILE", "message": "Multipart field 'file' is required"},
            )

        try:
            if os.name == "posix":
                os.chmod(vault_xlsx_path, 0o600)

            ingest_result = runner.ingest_xlsx(
                vault_xlsx_path,
                dataset_id=dataset_id,
                original_filename=original_filename,
                mode="L1",
            )
            dummy_res = runner.inspect_dummy(ingest_result, mode="L1")
        except EngineError as exc:
            vault_xlsx_path.unlink(missing_ok=True)
            _raise_for_engine_error(exc)
        except Exception as exc:
            vault_xlsx_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INGEST_FAILED", "message": str(exc)},
            ) from exc

        sensitive_cols = {
            s.table_name: [c.name for c in s.sensitive_columns]
            for s in ingest_result.sheets
        }
        record_id = new_record_id()
        ds_record = DatasetRecord(
            dataset_id=dataset_id,
            filename=original_filename,
            vault_xlsx_path=vault_xlsx_path,
            duckdb_path=ingest_result.duckdb_path,
            tier="L1",
            sheets=[s.to_dict() for s in ingest_result.sheets],
            sensitive_columns=sensitive_cols,
            dummy_twin=dummy_res.dummy_rows,
            total_rows=ingest_result.total_rows,
            formula_warnings=[w.message for w in ingest_result.warnings if w.code == "FORMULA_CACHE_MISSING"],
            audit_record_id=record_id,
        )
        state.register_dataset(ds_record)
        cache[dataset_id] = ingest_result
        _ensure_dataset_index(request, ds_record, rebuild=True)

        state.audit_store.create_record(
            AuditRecord(
                record_id=record_id,
                source="xlsx",
                dataset_id=dataset_id,
                target_name=original_filename,
                agent="panel",
                policy_version=state.config.masking_rules.policy_version,
                tier="L1",
                status="masked",
                summary=f"L1 zero-egress ingest · {ingest_result.total_rows} rows · {len(ingest_result.sheets)} sheets",
                steps=[
                    FlowStep(step=1, label="Ingested", detail=f"{original_filename} · {ingest_result.total_rows} rows", status="done"),
                    FlowStep(step=2, label="Isolated DB", detail=f"{len(ingest_result.sheets)} Vault tables", status="done"),
                    FlowStep(step=3, label="Sensitive cols", detail=f"{sum(len(v) for v in sensitive_cols.values())} detected", status="done"),
                    FlowStep(step=4, label="Dummy twin", detail="L1 zero-egress · 0 real bytes", status="done"),
                    FlowStep(step=5, label="Awaiting pipeline", detail="Original kept in Vault", status="pending"),
                ],
                metadata={
                    "sheet_count": len(ingest_result.sheets),
                    "total_rows": ingest_result.total_rows,
                    "warning_count": len(ingest_result.warnings),
                },
            )
        )

        # Pre-populate initial preview detections (first 20 rows across sheets) so Level 1 & Level 2
        # masking cards and counts are immediately available on first open without waiting for a refresh.
        try:
            _build_dataset_preview(
                ds_record,
                state=state,
                request=request,
                sheet=None,
                limit=20,
            )
        except Exception:
            pass

        safe = ds_record.to_safe_metadata()
        return {
            **safe,
            "datasetId": ds_record.dataset_id,
            "mode": ds_record.tier,
            "totalRows": ds_record.total_rows,
            "warnings": [w.to_dict() for w in ingest_result.warnings],
        }

    def _build_dataset_preview(
        ds: DatasetRecord,
        *,
        state: DaemonState,
        request: Request,
        sheet: str | None,
        limit: int,
    ) -> dict[str, Any]:
        selected_sheets = ds.sheets
        if sheet is not None:
            selected_sheets = [
                s for s in ds.sheets if s.get("sheetName") == sheet or s.get("tableName") == sheet
            ]
            if not selected_sheets:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail={"code": "sheet_not_found", "message": f"Sheet '{sheet}' not found"},
                )

        conn = duckdb.connect(str(ds.duckdb_path), read_only=True)
        preview_detections_by_token: dict[str, dict[str, Any]] = {}
        try:
            sheet_previews: list[dict[str, Any]] = []
            for s_meta in selected_sheets:
                table_name = str(s_meta["tableName"])
                sensitive_set = set(ds.sensitive_columns.get(table_name, []))
                col_sens_map = {
                    str(c.get("name")): str(c.get("sensitivity"))
                    for c in s_meta.get("columns", [])
                    if c.get("name") and c.get("sensitivity")
                }
                cur = conn.execute(f"SELECT * FROM {quote_ident(table_name)} LIMIT {int(limit)}")
                cols = [str(d[0]) for d in (cur.description or [])]
                raw_rows = cur.fetchall()

                preview_rows: list[dict[str, Any]] = []
                for r_idx, row in enumerate(raw_rows):
                    masked_cells: dict[str, Any] = {}
                    cell_spans: dict[str, list[dict[str, Any]]] = {}
                    for col, val in zip(cols, row):
                        if col == "row_id":
                            masked_cells[col] = _serialize_json_safe(val)
                            continue
                        if val is None or val == "":
                            masked_cells[col] = None
                            continue
                        text = str(_serialize_json_safe(val))
                        col_kind = _resolve_dataset_column_kind(
                            col,
                            col_sens_map.get(col, ""),
                            in_sensitive_set=(col in sensitive_set),
                        )
                        if (col in sensitive_set or (col_kind is not None and col_kind in _STRONG_SENSITIVE_KINDS)) and col_kind != "REMARK" and text not in ds.allowlist:
                            kind = col_kind or "SENSITIVE"
                            token = state.vault.register(kind, text, dataset_id=ds.dataset_id)
                            masked_cells[col] = token
                            cell_spans[col] = [
                                {
                                    "start": 0,
                                    "end": len(token),
                                    "token": token,
                                    "category": kind,
                                    "detector": "dataset_dict",
                                }
                            ]
                        else:
                            masked_text, spans = _mask_preview_text(text, dataset=ds, state=state, request=request)
                            masked_cells[col] = masked_text
                            if spans:
                                cell_spans[col] = spans
                        for sp in cell_spans.get(col, []):
                            tok = str(sp.get("token") or "")
                            if not tok:
                                continue
                            sheet_label = str(s_meta.get("sheetName") or table_name)
                            det = preview_detections_by_token.setdefault(
                                tok,
                                {
                                    "token": tok,
                                    "category": str(sp.get("category") or "SENSITIVE"),
                                    "detector": str(sp.get("detector") or "dataset_dict"),
                                    "locations": [],
                                    "count": 0,
                                    "sheet_counts": {},
                                },
                            )
                            det["count"] += 1
                            det["sheet_counts"][sheet_label] = (
                                int(det["sheet_counts"].get(sheet_label, 0)) + 1
                            )
                            if len(det["locations"]) < 20:
                                det["locations"].append(
                                    {
                                        "sheet": sheet_label,
                                        "row": r_idx + 1,
                                        "column": col,
                                    }
                                )
                    preview_rows.append(
                        {
                            "rowIndex": r_idx + 1,
                            "cells": masked_cells,
                            "spans": cell_spans,
                        }
                    )

                sheet_previews.append(
                    {
                        "sheetName": s_meta.get("sheetName"),
                        "tableName": table_name,
                        "columns": cols,
                        "sensitiveColumns": sorted(sensitive_set),
                        "rows": preview_rows,
                    }
                )
        finally:
            conn.close()

        if ds.audit_record_id and preview_detections_by_token:
            state.audit_store.upsert_detections(
                ds.audit_record_id,
                [
                    AuditDetectionEntry(
                        token=d["token"],
                        category=d["category"],
                        detector=d["detector"],
                        locations=d["locations"],
                        count=d["count"],
                        allowed=False,
                    )
                    for d in preview_detections_by_token.values()
                ],
                sheet_counts_by_token={
                    tok: d["sheet_counts"] for tok, d in preview_detections_by_token.items()
                },
            )

        return {
            "datasetId": ds.dataset_id,
            "filename": ds.filename,
            "tier": ds.tier,
            "allowlist": sorted(ds.allowlist),
            "customTerms": ds.custom_terms,
            "sheets": sheet_previews,
        }

    @router.get("/datasets/{dataset_id}/preview")
    def preview_dataset(
        dataset_id: str,
        request: Request,
        sheet: str | None = Query(default=None),
        limit: int = Query(default=20, ge=1, le=50),
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        ds = state.get_dataset(dataset_id)
        if ds is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": "Dataset not found"},
            )
        if not ds.duckdb_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_duckdb_missing", "message": "Dataset Vault DuckDB not found"},
            )
        return _build_dataset_preview(
            ds,
            state=state,
            request=request,
            sheet=sheet,
            limit=limit,
        )

    @router.post("/datasets/{dataset_id}/policy")
    def update_dataset_policy(
        dataset_id: str,
        payload: DatasetPolicyRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        allowlist = payload.allowlist if payload.allowlist is not None else payload.allow
        updated = state.update_dataset_policy(
            dataset_id,
            tier=payload.tier,
            sensitive_columns=payload.sensitive_columns,
            allowlist=allowlist,
            custom_terms=payload.custom_terms,
        )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": "Dataset not found"},
            )
        _ensure_dataset_index(request, updated, rebuild=True)
        return {
            "ok": True,
            **updated.to_safe_metadata(),
            "datasetId": updated.dataset_id,
            "mode": updated.tier,
            "totalRows": updated.total_rows,
        }

    @router.post("/datasets/{dataset_id}/delete")
    def delete_dataset(
        dataset_id: str,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        cache = _get_ingest_cache(request)
        try:
            deleted = state.delete_dataset(dataset_id)
        except StagingStateConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "staging_state_conflict", "message": str(exc)},
            ) from exc
        cache.pop(dataset_id, None)
        _get_masking_pipeline(request).drop_dataset_index(dataset_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": "Dataset not found"},
            )
        return {"ok": True, "deleted": True, "datasetId": dataset_id}

    # -- Audit Records (Zero Plaintext by Default + Explicit RAM Reveal) ------

    @router.get("/records")
    def list_records(
        request: Request,
        source: str = Query(default="all"),
        q: str | None = Query(default=None),
        query: str | None = Query(default=None),
        dataset_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        search_term = q if q is not None else query
        try:
            records = state.audit_store.list_records(
                source=source,
                query=search_term,
                dataset_id=dataset_id,
                limit=limit,
                offset=offset,
                include_detections=True,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "invalid_query", "message": str(exc)},
            ) from exc

        return {
            "records": [r.model_dump(mode="json") for r in records],
            "total": len(records),
            "source": source,
        }

    @router.get("/records/{record_id}")
    def get_record_detail(
        record_id: str,
        request: Request,
        source: str = Query(default="all"),
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        record = state.audit_store.get_record(record_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "record_not_found", "message": "Audit record not found"},
            )

        prev_id, next_id = state.audit_store.get_adjacent_record_ids(record_id, source=source)
        detail = record.model_dump(mode="json")
        # Never embed raw plaintext; clients explicitly call POST /records/{id}/reveal.
        staging_summary = None
        if record.staging_id:
            stg = state.get_staging(record.staging_id)
            if stg is not None:
                staging_summary = stg.to_panel_summary()

        return {
            **detail,
            "diffBlocks": detail.get("metadata", {}).get("diff_blocks", []),
            "prevRecordId": prev_id,
            "nextRecordId": next_id,
            "staging": staging_summary,
            "memoryOnlyNotice": "原值只存在这台电脑的内存里：指向或选中时才显示，守护进程重启后就没有了。磁盘上的审计记录只留类别、位置和次数。",
        }

    @router.post("/records/{record_id}/reveal")
    def reveal_record_token(
        record_id: str,
        payload: RecordRevealRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        record = state.audit_store.get_record(record_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "record_not_found", "message": "Audit record not found"},
            )
        try:
            validate_placeholder_token(payload.token)
        except AuditPolicyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "invalid_token", "message": str(exc)},
            ) from exc

        if not state.audit_store.has_token_in_record(record_id, payload.token):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "token_not_in_record", "message": "Token does not belong to this audit record"},
            )
        result = state.vault.reveal(payload.token)
        return result.model_dump(mode="json")

    @router.post("/records/{record_id}/allow")
    def toggle_record_allow(
        record_id: str,
        payload: RecordAllowRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        try:
            updated = state.audit_store.toggle_detection_allow(
                record_id,
                payload.token,
                payload.allowed,
            )
        except AuditPolicyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "invalid_token", "message": str(exc)},
            ) from exc

        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "record_or_token_not_found", "message": "Audit record or token not found"},
            )

        # Keep session allowlist and dataset allowlist synced & reversible when in RAM.
        revealed = state.vault.reveal(payload.token)
        if revealed.available and revealed.plaintext:
            if payload.allowed:
                state.add_allowed_term(revealed.plaintext)
            else:
                state.remove_allowed_term(revealed.plaintext)
            if updated.dataset_id:
                ds = state.get_dataset(updated.dataset_id)
                if ds is not None:
                    new_allow = set(ds.allowlist)
                    if payload.allowed:
                        new_allow.add(revealed.plaintext)
                    else:
                        new_allow.discard(revealed.plaintext)
                    state.update_dataset_policy(ds.dataset_id, allowlist=new_allow)

        return {
            "ok": True,
            "record": updated.model_dump(mode="json"),
        }

    @router.post("/records/intercept")
    def create_intercept_record(
        payload: InterceptAuditRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        safe_name = os.path.basename(payload.filename.strip()) or "unknown"
        record_id = new_record_id()
        rec = state.audit_store.create_record(
            AuditRecord(
                record_id=record_id,
                source="intercept",
                target_name=safe_name,
                agent=payload.agent,
                policy_version=state.config.masking_rules.policy_version,
                tier="L1",
                status="intercepted",
                summary=f"已拦截受保护表格误拖 · {safe_name} ({payload.surface})",
                steps=[
                    FlowStep(step=1, label="拦截普通上传", detail=payload.surface, status="done"),
                    FlowStep(step=2, label="阻断写盘", detail="0 字节进入附件目录", status="done"),
                    FlowStep(step=3, label="阻断侧车", detail="0 字节生成 .txt 侧车", status="done"),
                    FlowStep(step=4, label="保护模型上下文", detail="0 字节敏感行进入提示词", status="done"),
                    FlowStep(step=5, label="引导安全入口", detail="请使用脱敏表格入口", status="done"),
                ],
                metadata={"surface": payload.surface, "reason": payload.reason},
            )
        )
        return {"ok": True, "record": rec.model_dump(mode="json")}

    # -- Stagings (Maker-Checker Plaintext Diff & Panel-Direct Atomic Commit) -

    @router.get("/stagings")
    def list_stagings(
        request: Request,
        dataset_id: str | None = Query(default=None),
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        return {
            "stagings": [s.to_panel_summary() for s in state.list_stagings(dataset_id=dataset_id)]
        }

    @router.get("/stagings/{staging_id}/diff")
    def get_staging_diff(
        staging_id: str,
        request: Request,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=200),
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        stg = state.get_staging(staging_id)
        if stg is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "staging_not_found", "message": "Staging snapshot not found"},
            )

        columns: list[str] = []
        staged_rows: list[dict[str, Any]] = []
        raw_rows_by_id: dict[Any, dict[str, Any]] = {}
        total_rows = 0

        if stg.duckdb_path.is_file() and stg.status != "discarded":
            conn: Any = None
            try:
                conn = duckdb.connect(str(stg.duckdb_path), read_only=True)
                qtable = quote_ident(stg.staging_table_name)
                total_rows = int(conn.execute(f"SELECT COUNT(*) FROM {qtable}").fetchone()[0])
                cur = conn.execute(
                    f"SELECT * FROM {qtable} LIMIT {int(limit)} OFFSET {int(offset)}"
                )
                columns = [str(d[0]) for d in (cur.description or [])]
                for row in cur.fetchall():
                    staged_rows.append(
                        {col: _serialize_json_safe(val) for col, val in zip(columns, row)}
                    )
                ds = state.get_dataset(stg.dataset_id)
                if ds and len(ds.sheets) == 1 and staged_rows and "row_id" in columns:
                    primary_raw_table = str(ds.sheets[0].get("tableName") or "")
                    row_ids = [r["row_id"] for r in staged_rows if r.get("row_id") is not None]
                    if primary_raw_table and row_ids:
                        placeholders = ", ".join(["?"] * len(row_ids))
                        raw_cur = conn.execute(
                            f"SELECT * FROM {quote_ident(primary_raw_table)} WHERE row_id IN ({placeholders})",
                            row_ids,
                        )
                        raw_cols = [str(d[0]) for d in (raw_cur.description or [])]
                        for r in raw_cur.fetchall():
                            row_dict = {c: _serialize_json_safe(v) for c, v in zip(raw_cols, r)}
                            raw_rows_by_id[row_dict.get("row_id")] = row_dict
            except (duckdb.Error, OSError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "code": "staging_diff_unavailable",
                        "message": "Failed to read frozen staging snapshot for plaintext diff review.",
                    },
                ) from exc
            finally:
                if conn is not None:
                    conn.close()
        elif stg.status == "discarded":
            staged_rows = []
            total_rows = 0
        else:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "code": "staging_diff_unavailable",
                    "message": "Staging Vault DuckDB file is missing; cannot verify plaintext diff.",
                },
            )

        operation = "UPSERT" if stg.write_mode == "upsert" else "INSERT"
        diff_items = []
        for idx, row in enumerate(staged_rows):
            item: dict[str, Any] = {
                "index": offset + idx,
                "operation": operation,
                "stagedRow": row,
            }
            if "row_id" in row and row["row_id"] in raw_rows_by_id:
                item["rawRow"] = raw_rows_by_id[row["row_id"]]
            diff_items.append(item)

        return {
            **stg.to_panel_summary(),
            "stagingId": stg.staging_id,
            "stagingHash": stg.staging_hash,
            "commitId": stg.commit_id,
            "columns": columns,
            "totalRows": total_rows,
            "offset": offset,
            "limit": limit,
            "rows": diff_items,
        }

    @router.post("/stagings/{staging_id}/approve-commit")
    def approve_and_commit_staging(
        staging_id: str,
        payload: ApproveCommitRequest,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        db_service = _get_db_service(request)

        try:
            stg, already_committed = state.claim_staging_for_commit(
                staging_id,
                payload.staging_hash,
                client_commit_id=payload.commit_id,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "staging_not_found", "message": str(exc)},
            ) from exc
        except StagingHashMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "staging_hash_mismatch", "message": str(exc)},
            ) from exc
        except StagingStateConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "staging_state_conflict", "message": str(exc)},
            ) from exc

        if already_committed and stg.commit_result is not None:
            return {
                **stg.commit_result,
                "ok": True,
                "alreadyCommitted": True,
            }

        try:
            result = db_service.approve_and_commit_staging(
                stg,
                staging_hash=payload.staging_hash,
                client_commit_id=payload.commit_id,
            )
        except DbServiceError as exc:
            state.release_staging_commit_claim(staging_id)
            _raise_for_db_error(exc)
        except Exception:
            state.release_staging_commit_claim(staging_id)
            raise

        state.mark_staging_committed(staging_id, payload.staging_hash, result)
        if stg.audit_record_id:
            state.audit_store.update_record_status(
                stg.audit_record_id,
                "committed",
                summary=f"已原子提交 {result.get('rowsAffected', 0)} 行至 {stg.target_table}",
                metadata_patch={
                    "commit_id": result.get("commitId"),
                    "rows_affected": result.get("rowsAffected", 0),
                    "committed_at": result.get("committedAt"),
                },
            )
        return result

    @router.post("/stagings/{staging_id}/discard")
    def discard_staging(
        staging_id: str,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        try:
            stg = state.discard_staging(staging_id)
        except StagingStateConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "staging_state_conflict", "message": str(exc)},
            ) from exc

        if stg is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "staging_not_found", "message": "Staging snapshot not found"},
            )

        if stg.duckdb_path.is_file():
            try:
                conn = duckdb.connect(str(stg.duckdb_path), read_only=False)
                try:
                    conn.execute(f"DROP TABLE IF EXISTS {quote_ident(stg.staging_table_name)}")
                finally:
                    conn.close()
            except duckdb.Error:
                pass

        if stg.audit_record_id:
            state.audit_store.update_record_status(
                stg.audit_record_id,
                "discarded",
                summary=f"暂存表 {staging_id} 已丢弃，未触碰正式库",
            )

        return {
            "ok": True,
            "stagingId": staging_id,
            "status": "discarded",
        }

    # -- Exports (Single-Use Ticket & Attachment Stream) ----------------------

    @router.post("/exports/{export_id}/ticket")
    def create_export_ticket(
        export_id: str,
        request: Request,
        _role: Any = Depends(panel_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        ticket = state.issue_download_ticket(export_id)
        if ticket is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "export_not_found", "message": "Export not found"},
            )
        return {
            "exportId": export_id,
            "ticket": ticket.ticket,
            "expiresInSeconds": int(state._download_ticket_ttl_seconds),
        }

    @router.get("/exports/{export_id}/download")
    def download_export(
        export_id: str,
        request: Request,
        ticket: str = Query(..., min_length=8),
    ) -> StreamingResponse:
        state = _get_daemon_state(request)
        # If an Authorization header is sent, strictly require panel_token (reject bridge_token with 403).
        if request.headers.get("authorization") is not None:
            _require_role(request, ("panel",))

        export_rec = state.consume_download_ticket(export_id, ticket)
        if export_rec is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "invalid_download_ticket", "message": "Invalid, expired, or already used download ticket"},
            )

        resolved_exports_dir = state.config.vault_exports_dir.resolve(strict=False)
        resolved_file = export_rec.file_path.resolve(strict=False)
        try:
            resolved_file.relative_to(resolved_exports_dir)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "export_path_outside_vault", "message": "Export path outside Vault"},
            ) from exc

        if not resolved_file.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "export_file_missing", "message": "Export file not found on disk"},
            )

        ascii_fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", export_rec.download_filename).strip("._") or f"{export_id}.xlsx"
        if not ascii_fallback.lower().endswith(".xlsx"):
            ascii_fallback = f"{ascii_fallback}.xlsx"
        quoted_utf8 = urllib.parse.quote(export_rec.download_filename)
        headers = {
            "Content-Disposition": f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{quoted_utf8}",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        return StreamingResponse(
            _stream_file_chunks(resolved_file),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers=headers,
        )

    # -- Local Plaintext Viewer for db_browse ---------------------------------

    @router.get("/view/{browse_id}")
    def view_browse_result(
        browse_id: str,
        request: Request,
        format: Literal["html", "json"] | None = Query(default=None),
        _role: Any = Depends(panel_auth),
    ) -> Any:
        state = _get_daemon_state(request)
        view = state.get_browse_view(browse_id)
        if view is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "browse_view_not_found", "message": "Browse view not found or expired"},
            )

        accept = (request.headers.get("accept") or "").lower()
        want_json = format == "json" or (format is None and "application/json" in accept and "text/html" not in accept)
        if want_json:
            return {
                "browseId": view.browse_id,
                "connection": view.connection,
                "sql": view.sql_summary,
                "columns": view.columns,
                "rows": view.rows,
                "rowCount": view.row_count,
                "durationMs": view.duration_ms,
                "createdAt": view.created_at,
            }

        page = _render_browse_html(
            browse_id=view.browse_id,
            connection=view.connection,
            sql_summary=view.sql_summary,
            columns=view.columns,
            rows=view.rows,
            row_count=view.row_count,
            duration_ms=view.duration_ms,
        )
        return HTMLResponse(content=page, headers={"Cache-Control": "no-store"})

    return router


# ---------------------------------------------------------------------------
# Bridge Router Factory (bridge_token ONLY; 6 canonical FR-2 MCP tools)
# ---------------------------------------------------------------------------


def create_bridge_router(
    *,
    require_bridge_auth: Callable[..., Any] | None = None,
) -> APIRouter:
    bridge_auth = require_bridge_auth or _default_require_bridge_auth
    router = APIRouter(prefix="/bridge")

    @router.post("/tools/db_list_connections")
    def bridge_db_list_connections(
        payload: DbListConnectionsToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        # Built field by field on purpose: a new key on DbService.list_connections()
        # must never reach the agent through this route without an explicit decision.
        connections = [
            {
                "name": item["name"],
                "dialect": item["dialect"],
                "readOnly": True,
                "hasWriteCredential": bool(item["hasWriteCredential"]),
            }
            for item in db_service.list_connections()
        ]
        return {"connections": connections, "count": len(connections)}

    @router.post("/tools/db_schema")
    def bridge_db_schema(
        payload: DbSchemaToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            return db_service.db_schema(payload.connection, table=payload.table)
        except DbServiceError as exc:
            _raise_for_db_error(exc)

    @router.post("/tools/db_browse")
    def bridge_db_browse(
        payload: DbBrowseToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            result = db_service.db_browse(
                payload.connection,
                payload.sql,
                max_rows=payload.max_rows,
                agent=payload.agent,
            )
        except DbServiceError as exc:
            _raise_for_db_error(exc)
        # Strict FR-2 whitelist: opaque browseId ONLY (zero URLs, zero raw rows).
        return {
            "browseId": result["browseId"],
            "rowCount": result["rowCount"],
            "columns": result["columns"],
            "durationMs": result["durationMs"],
        }

    @router.post("/tools/db_query_masked")
    def bridge_db_query_masked(
        payload: DbQueryMaskedToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            return db_service.db_query_masked(
                payload.connection,
                payload.sql,
                limit=payload.limit,
                agent=payload.agent,
            )
        except DbServiceError as exc:
            _raise_for_db_error(exc)

    @router.post("/tools/db_export_xlsx")
    def bridge_db_export_xlsx(
        payload: DbExportXlsxToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        db_service = _get_db_service(request)
        try:
            result = db_service.db_export_xlsx(
                payload.connection,
                payload.sql,
                output_name=payload.output_name,
                sheet_spec=payload.sheet_spec,
                agent=payload.agent,
            )
        except DbServiceError as exc:
            _raise_for_db_error(exc)
        # Strict FR-2 whitelist: opaque exportId ONLY (zero URLs, zero disk paths).
        return {
            "ok": True,
            "exportId": result["exportId"],
            "rowCount": result["rowCount"],
            "columns": result["columns"],
            "durationMs": result["durationMs"],
        }

    @router.post("/tools/xlsx_inspect_dummy")
    def bridge_xlsx_inspect_dummy(
        payload: XlsxInspectDummyToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)
        cache = _get_ingest_cache(request)

        ds = state.get_dataset(payload.dataset_id)
        ingest_result = cache.get(payload.dataset_id)
        if ds is None or ingest_result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": f"Dataset '{payload.dataset_id}' not found"},
            )

        remark_masker = getattr(request.app.state, "l2_remark_masker", None)
        if remark_masker is None and ds.tier == "L2" and payload.include_masked_text_samples > 0:
            pipeline = _get_masking_pipeline(request)
            ds_index = _ensure_dataset_index(request, ds)
            effective_allow = set(ds.allowlist) | state.list_allowed_terms()
            remark_masker = pipeline.make_remark_masker(
                dataset_id=ds.dataset_id,
                dataset_index=ds_index,
                allowlist=effective_allow,
                custom_terms=ds.custom_terms,
                require_guard=True,
            )
        try:
            inspected = runner.inspect_dummy(
                ingest_result,
                sheet=payload.sheet,
                mode=ds.tier,
                l2_authorized=(ds.tier == "L2"),
                include_masked_text_samples=payload.include_masked_text_samples,
                remark_masker=remark_masker,
            )
        except EngineError as exc:
            _raise_for_engine_error(exc)

        raw = inspected.to_mcp_dict()
        # Strict FR-2 whitelist: { sheets, dummyRows, maskedRemarkSamples?, mode }.
        response: dict[str, Any] = {
            "sheets": raw["sheets"],
            "dummyRows": raw["dummyRows"],
            "mode": raw["mode"],
        }
        if raw["mode"] == "L2":
            response["maskedRemarkSamples"] = raw.get("maskedRemarkSamples", [])
        else:
            response["maskedRemarkSamples"] = []
        return response

    @router.post("/tools/xlsx_run_pipeline")
    async def bridge_xlsx_run_pipeline(
        payload: XlsxRunPipelineToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)
        db_service = _get_db_service(request)
        cache = _get_ingest_cache(request)

        ds = state.get_dataset(payload.dataset_id)
        ingest_result = cache.get(payload.dataset_id)
        if ds is None or ingest_result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": f"Dataset '{payload.dataset_id}' not found"},
            )

        l2_spec: L2ExtractSpec | None = None
        if payload.l2_extract_spec is not None:
            l2_spec = L2ExtractSpec(
                source_table=payload.l2_extract_spec.source_table,
                source_column=payload.l2_extract_spec.source_column,
                target_columns=tuple(payload.l2_extract_spec.target_columns),
                row_id_column=payload.l2_extract_spec.row_id_column,
            )

        constraints: list[ColumnConstraint] = []
        target_fingerprint: str | None = None
        try:
            if payload.exec_mode == "stage_real":
                # One look at the connection: its schema, and where its write account lives now, which the
                # panel checks again before the commit. Read apart, a connection saved in between would pair
                # one configuration's schema with another's target.
                schema_info, target_fingerprint = db_service.schema_and_write_target(
                    payload.target_connection, table=payload.target_table
                )
            else:
                schema_info = db_service.db_schema(payload.target_connection, table=payload.target_table)
            constraints = _build_constraints_from_schema(schema_info, payload.target_table)
        except ConnectionNotFoundError:
            if payload.exec_mode == "stage_real":
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail={
                        "code": "connection_not_found",
                        "message": f"Unknown target_connection: {payload.target_connection}",
                    },
                )
        except DbServiceError as exc:
            # Allow test_dummy even if target DB schema lookup is unavailable.
            if payload.exec_mode == "stage_real":
                _raise_for_db_error(exc)

        try:
            result = runner.run_phase1_pipeline(
                dataset_id=ds.dataset_id,
                duckdb_sql=payload.duckdb_sql,
                exec_mode=payload.exec_mode,
                dataset_mode=ds.tier,
                l2_extract_spec=l2_spec,
                target_constraints=constraints,
                write_mode=payload.write_mode,
                sdc_k=state.config.masking_rules.sdc_min_cell_size,
                dataset_meta=ingest_result,
            )
        except EngineError as exc:
            _raise_for_engine_error(exc)

        final_result = result
        l2_detections: list[AuditDetectionEntry] = []
        l2_diff_blocks: list[dict[str, Any]] = []

        if (
            payload.exec_mode == "stage_real"
            and ds.tier == "L2"
            and l2_spec is not None
            and result.staging_id
            and result.unmatched_table
        ):
            run_id = result.run_id or result.unmatched_table.removeprefix("staging_unmatched_")
            pipeline = _get_masking_pipeline(request)
            ds_index = _ensure_dataset_index(request, ds)
            l2_worker = _get_l2_worker(request)
            effective_allow = sorted(set(ds.allowlist) | state.list_allowed_terms())

            def _cleanup_failed_stage() -> None:
                if ds.duckdb_path.is_file():
                    try:
                        dconn = duckdb.connect(str(ds.duckdb_path), read_only=False)
                        try:
                            if result.staging_table:
                                dconn.execute(f"DROP TABLE IF EXISTS {quote_ident(result.staging_table)}")
                            if result.unmatched_table:
                                dconn.execute(f"DROP TABLE IF EXISTS {quote_ident(result.unmatched_table)}")
                        finally:
                            dconn.close()
                    except duckdb.Error:
                        pass

            bound_policy_revision = ds.policy_revision
            try:
                l2_res = await l2_worker.run(
                    duckdb_path=ds.duckdb_path,
                    dataset_id=ds.dataset_id,
                    dataset_tier=ds.tier,
                    staging_id=result.staging_id,
                    run_id=run_id,
                    l2_extract_spec=l2_spec,
                    policy_version=state.config.masking_rules.policy_version,
                    dataset_index=ds_index,
                    allowlist=effective_allow,
                    custom_terms=ds.custom_terms,
                    authorize_batch=lambda: state.is_dataset_l2_authorized(
                        ds.dataset_id,
                        expected_policy_revision=bound_policy_revision,
                    ),
                )
            except (L2FailClosedError, GuardUnavailableError) as exc:
                _cleanup_failed_stage()
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={"code": "L2_FAIL_CLOSED", "message": str(exc)},
                ) from exc
            except (L2ExtractError, PromptInjectionBlockedError) as exc:
                _cleanup_failed_stage()
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail={"code": "L2_EXTRACT_FAILED", "message": str(exc)},
                ) from exc

            snapshot, merged_sdc, merged_insert, merged_update = runner.revalidate_staging(
                ds.dataset_id,
                result.staging_id,
                target_constraints=constraints,
                write_mode=payload.write_mode,
                sdc_k=state.config.masking_rules.sdc_min_cell_size,
            )
            l2_detections = list(l2_res.detections)
            if l2_detections:
                state.vault.pin_batch(result.staging_id, [d.token for d in l2_detections])
                fields_by_row: dict[Any, list[dict[str, Any]]] = {}
                for d in l2_detections:
                    locs = d.locations or [{"row": 1, "column": l2_spec.source_column}]
                    for loc in locs:
                        row_key = loc.get("row", 1)
                        if row_key not in fields_by_row and len(fields_by_row) >= 10:
                            continue
                        row_fields = fields_by_row.setdefault(row_key, [])
                        if any(f["token"] == d.token for f in row_fields):
                            continue
                        row_fields.append(
                            {
                                "column": str(loc.get("column") or l2_spec.source_column),
                                "token": d.token,
                                "masked": d.token,
                                "category": d.category,
                                "detector": d.detector,
                                "count": d.count,
                            }
                        )
                l2_diff_blocks = [
                    {
                        "sheet": l2_spec.source_table,
                        "row": row_key,
                        "fields": row_fields,
                    }
                    for row_key, row_fields in fields_by_row.items()
                    if row_fields
                ]

            final_result = PipelineResult(
                exec_mode="stage_real",
                dataset_id=ds.dataset_id,
                staging_id=result.staging_id,
                staging_hash=l2_res.staging_hash,
                commit_id=l2_res.commit_id,
                stats=PipelineStats(
                    total_rows=snapshot.row_count,
                    insert_count=merged_insert,
                    update_count=merged_update,
                    regex_hit_rate=result.stats.regex_hit_rate,
                    qllm_calls=l2_res.qllm_calls,
                ),
                sdc_report=merged_sdc,
                output_columns=snapshot.columns,
                staging_table=result.staging_table,
                unmatched_table=None,
                run_id=run_id,
                unmatched_count=0,
                rewritten_regexp_extract_count=result.rewritten_regexp_extract_count,
            )

        if payload.exec_mode == "stage_real" and final_result.staging_id and final_result.staging_hash and final_result.staging_table:
            record_id = new_record_id()
            stg_rec = StagingRecord(
                staging_id=final_result.staging_id,
                dataset_id=ds.dataset_id,
                staging_hash=final_result.staging_hash,
                target_connection=payload.target_connection,
                target_table=payload.target_table,
                write_mode=payload.write_mode,
                staging_table_name=final_result.staging_table,
                duckdb_path=ds.duckdb_path,
                target_fingerprint=target_fingerprint or "",
                commit_id=final_result.commit_id or "",
                status="pending_review",
                stats=final_result.stats.to_dict(),
                sdc_error_clusters=final_result.sdc_report.to_mcp_clusters(),
                audit_record_id=record_id,
            )
            state.register_staging(stg_rec)

            audit_rec = AuditRecord(
                record_id=record_id,
                source="xlsx",
                dataset_id=ds.dataset_id,
                connection_id=payload.target_connection,
                staging_id=final_result.staging_id,
                target_name=f"{ds.filename} → {payload.target_table}",
                agent=payload.agent,
                policy_version=state.config.masking_rules.policy_version,
                tier=ds.tier,
                status="pending_review",
                summary=f"{ds.tier} staging pending review · {final_result.stats.total_rows} rows → {payload.target_connection}.{payload.target_table}",
                steps=[
                    FlowStep(step=1, label="Ingested", detail=f"{ds.filename}", status="done"),
                    FlowStep(step=2, label="Phase 1 SQL", detail=f"{final_result.stats.total_rows} rows", status="done"),
                    FlowStep(
                        step=3,
                        label="Phase 2 extract" if final_result.stats.qllm_calls > 0 else "SDC checks",
                        detail=f"Q-LLM {final_result.stats.qllm_calls} batches · {len(final_result.sdc_report.clusters)} clusters",
                        status="done",
                    ),
                    FlowStep(step=4, label="Local staging", detail=final_result.staging_id, status="done"),
                    FlowStep(step=5, label="Awaiting approval", detail="Review plaintext diff before commit", status="pending"),
                ],
                detections=l2_detections,
                metadata={
                    "target_table": payload.target_table,
                    "write_mode": payload.write_mode,
                    "stats": final_result.stats.to_dict(),
                    "staging_hash": final_result.staging_hash,
                    "diff_blocks": l2_diff_blocks,
                },
            )
            audit_rec.recompute_counts()
            state.audit_store.create_record(audit_rec)

        # Strict FR-2 whitelist: { stagingId, stagingHash, stats, sdcErrorClusters } ONLY.
        return final_result.to_mcp_dict()

    @router.post("/tools/xlsx_browse")
    def bridge_xlsx_browse(
        payload: XlsxBrowseToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)

        ds = state.get_dataset(payload.dataset_id)
        if ds is None or not ds.duckdb_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": f"Dataset '{payload.dataset_id}' not found"},
            )

        capped = min(max(1, int(payload.max_rows)), HARD_BROWSE_MAX_ROWS)
        try:
            q_res = runner.run_readonly_query(
                dataset_id=ds.dataset_id,
                duckdb_sql=payload.sql,
                max_rows=capped,
                duckdb_path=ds.duckdb_path,
            )
        except EngineError as exc:
            _raise_for_engine_error(exc)

        columns = list(q_res.columns)
        rows = [[_serialize_json_safe(v) for v in row] for row in q_res.rows]
        _, _, known_base_cols = _build_dataset_sql_context(ds)
        safe_columns = _sanitize_output_columns(columns, dialect="postgres", known_base_columns=known_base_cols)
        audit_sql = sanitize_sql_for_audit(q_res.normalized_sql, dialect="postgres")
        audit_columns = _sanitize_audit_columns(safe_columns, dialect="postgres")
        browse_id = f"brw_{secrets.token_hex(8)}"
        record_id = new_record_id()

        state.register_browse_view(
            connection=f"{ds.filename} ({ds.dataset_id})",
            sql_summary=audit_sql,
            columns=columns,
            rows=rows,
            duration_ms=float(q_res.duration_ms),
            browse_id=browse_id,
            audit_record_id=record_id,
        )

        model_payload = {
            "browseId": browse_id,
            "datasetId": ds.dataset_id,
            "rowCount": len(rows),
            "columns": safe_columns,
            "truncated": q_res.truncated,
            "durationMs": q_res.duration_ms,
        }
        state.audit_store.create_record(
            AuditRecord(
                record_id=record_id,
                source="xlsx",
                dataset_id=ds.dataset_id,
                browse_id=browse_id,
                target_name=f"{ds.filename} · xlsx_browse",
                agent=payload.agent,
                policy_version=state.config.masking_rules.policy_version,
                tier=ds.tier,
                status="browsed",
                summary=f"xlsx_browse · {len(rows)} 行 · 0 字节出网",
                steps=[
                    FlowStep(step=1, label="本地只读查询", detail=f"{ds.filename} · {len(rows)} 行", status="done"),
                    FlowStep(step=2, label="全列隔离", detail=f"0 字节原行给模型 · {q_res.duration_ms}ms", status="done"),
                    FlowStep(step=3, label="本机登记视图", detail=browse_id, status="done"),
                    FlowStep(step=4, label="仅回不透明 ID", detail=f"{payload.agent} 仅收到行数与列名", status="done"),
                    FlowStep(step=5, label="明文留本机", detail="仅通过鉴权面板查阅", status="done"),
                ],
                metadata={
                    "tool": "xlsx_browse",
                    "dataset_id": ds.dataset_id,
                    "sql": audit_sql,
                    "columns": audit_columns,
                    "row_count": len(rows),
                    "truncated": q_res.truncated,
                    "duration_ms": q_res.duration_ms,
                    "model_payload": {**model_payload, "columns": audit_columns},
                },
            )
        )

        # Strict FR-2 whitelist: opaque browseId ONLY (zero URLs, zero raw rows, zero disk paths).
        return model_payload

    @router.post("/tools/xlsx_query_masked")
    def bridge_xlsx_query_masked(
        payload: XlsxQueryMaskedToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)

        ds = state.get_dataset(payload.dataset_id)
        if ds is None or not ds.duckdb_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": f"Dataset '{payload.dataset_id}' not found"},
            )

        hard_cap = min(state.config.masking_rules.db_query_masked_max_rows, MAX_MASKED_QUERY_ROWS)
        effective_limit = min(max(1, int(payload.limit or hard_cap)), hard_cap)

        base_table_schemas, table_col_strategies, known_base_cols = _build_dataset_sql_context(ds)
        allowed_tables = [
            str(s_meta.get("tableName") or "").strip()
            for s_meta in ds.sheets
            if str(s_meta.get("tableName") or "").strip()
        ]
        rules_dict = state.config.masking_rules.model_dump(mode="python")
        dummy_cfg = SimpleNamespace(dialect="duckdb", masking_columns={})

        try:
            normalized = validate_and_normalize_sql(payload.sql, allowed_tables=allowed_tables or None)
        except EngineError as exc:
            _raise_for_engine_error(exc)
        try:
            validate_masked_query_predicates(
                normalized.sql,
                dummy_cfg,
                rules_dict,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
            )
        except DbServiceError as exc:
            _raise_for_db_error(exc)

        try:
            q_res = runner.run_readonly_query(
                dataset_id=ds.dataset_id,
                duckdb_sql=payload.sql,
                max_rows=effective_limit,
                duckdb_path=ds.duckdb_path,
            )
        except EngineError as exc:
            _raise_for_engine_error(exc)

        columns = list(q_res.columns)
        safe_columns = _sanitize_output_columns(columns, dialect="postgres", known_base_columns=known_base_cols)
        pos_inferred = _infer_positional_strategies_from_sql(
            q_res.normalized_sql,
            columns,
            dummy_cfg,
            rules_dict,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
        )

        pos_strategies: list[dict[str, Any] | None] = []
        masked_columns_summary: dict[str, str] = {}
        for idx, (raw_col, display_col) in enumerate(zip(columns, safe_columns)):
            inferred = pos_inferred[idx] if idx < len(pos_inferred) else None
            if inferred is not None and inferred.get("skip"):
                pos_strategies.append(None)
                continue
            configured = (
                rules_dict.get("columns", {}).get(raw_col)
                if isinstance(rules_dict.get("columns"), dict)
                else None
            )
            conf_strat: dict[str, Any] | None = None
            if isinstance(configured, dict):
                conf_strat = {
                    "kind": str(configured.get("kind") or "SENSITIVE").upper(),
                    "strategy": str(configured.get("strategy") or "pseudonym"),
                    "detector": f"configured:{configured.get('strategy') or 'pseudonym'}",
                }
            auto_kind = detect_sensitive_column_kind(raw_col)
            auto_strat: dict[str, Any] | None = None
            if auto_kind is not None:
                auto_strat = {
                    "kind": auto_kind,
                    "strategy": "range" if auto_kind == "AMOUNT" else "pseudonym",
                    "detector": f"auto_column:{auto_kind}",
                }
            eff_strat = _merge_strategies(_merge_strategies(inferred, conf_strat), auto_strat)
            pos_strategies.append(eff_strat)
            if _is_masking_strategy(eff_strat):
                prev_kind = masked_columns_summary.get(display_col)
                if prev_kind is None or _strategy_priority(eff_strat) > _SENSITIVITY_PRIORITY.get(prev_kind, -1):
                    masked_columns_summary[display_col] = str(eff_strat["kind"])  # type: ignore[index]

        effective_allow = set(state.config.masking_rules.allowlist) | set(ds.allowlist) | state.list_allowed_terms()
        effective_allow_lower = {term.strip().lower() for term in effective_allow if term and term.strip()}

        def _is_allowed(val_str: str) -> bool:
            norm = val_str.strip().lower()
            return bool(norm) and norm in effective_allow_lower

        pipeline = _get_masking_pipeline(request)
        _ensure_dataset_index(request, ds)

        masked_rows: list[dict[str, Any]] = []
        hit_summary: dict[str, int] = {}
        detections_by_token: dict[str, dict[str, Any]] = {}
        diff_blocks: list[dict[str, Any]] = []

        for row_idx, raw_row in enumerate(q_res.rows):
            out_row: dict[str, Any] = {}
            changed_fields: list[dict[str, Any]] = []
            for col_idx, (display_col, raw_val) in enumerate(zip(safe_columns, raw_row)):
                audit_col = _sanitize_audit_column_name(display_col, dialect="postgres")
                val = _serialize_json_safe(raw_val)
                if val is None or val == "":
                    out_row[display_col] = val
                    continue

                strat = pos_strategies[col_idx] if col_idx < len(pos_strategies) else None
                if strat is not None and strat.get("strategy") == "remark":
                    plain_str = str(val)
                    if ds.tier == "L1":
                        if _is_allowed(plain_str):
                            out_row[display_col] = val
                            continue
                        token = state.vault.register("REMARK", plain_str, dataset_id=ds.dataset_id)
                        out_row[display_col] = token
                        hit_summary["REMARK"] = hit_summary.get("REMARK", 0) + 1
                        det = detections_by_token.setdefault(
                            token,
                            {
                                "token": token,
                                "category": "REMARK",
                                "detector": "l1_remark_redact",
                                "locations": [],
                                "count": 0,
                            },
                        )
                        det["count"] += 1
                        if len(det["locations"]) < 20:
                            det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                        changed_fields.append({"column": audit_col, "token": token, "masked": token})
                    else:
                        m_res = pipeline.mask_text(
                            plain_str,
                            dataset_id=ds.dataset_id,
                            allowlist=effective_allow,
                            custom_terms=ds.custom_terms,
                            require_guard=False,
                        )
                        out_row[display_col] = m_res.masked
                        if m_res.hits:
                            for hit in m_res.hits:
                                h_kind = str(hit.get("category") or "SENSITIVE").upper()
                                h_tok = str(hit.get("token") or "")
                                if not h_tok:
                                    continue
                                hit_summary[h_kind] = hit_summary.get(h_kind, 0) + 1
                                det = detections_by_token.setdefault(
                                    h_tok,
                                    {
                                        "token": h_tok,
                                        "category": h_kind,
                                        "detector": str(hit.get("detector") or "masking_pipeline"),
                                        "locations": [],
                                        "count": 0,
                                    },
                                )
                                det["count"] += 1
                                if len(det["locations"]) < 20:
                                    det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                            first_tok = str(m_res.hits[0].get("token") or "")
                            changed_fields.append({"column": audit_col, "token": first_tok, "masked": m_res.masked})
                elif strat is not None:
                    kind = str(strat["kind"]).upper()
                    plain_str = str(val)
                    if _is_allowed(plain_str):
                        out_row[display_col] = val
                        continue
                    token = state.vault.register(kind, plain_str, dataset_id=ds.dataset_id)
                    masked_val = _bucket_amount(plain_str) if strat.get("strategy") == "range" else token
                    out_row[display_col] = masked_val
                    hit_summary[kind] = hit_summary.get(kind, 0) + 1
                    det = detections_by_token.setdefault(
                        token,
                        {
                            "token": token,
                            "category": kind,
                            "detector": str(strat.get("detector") or f"dataset_column:{kind}"),
                            "locations": [],
                            "count": 0,
                        },
                    )
                    det["count"] += 1
                    if len(det["locations"]) < 20:
                        det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                    changed_fields.append({"column": audit_col, "token": token, "masked": masked_val})
                elif isinstance(val, str):
                    m_res = pipeline.mask_text(
                        val,
                        dataset_id=ds.dataset_id,
                        allowlist=effective_allow,
                        custom_terms=ds.custom_terms,
                        require_guard=False,
                    )
                    out_row[display_col] = m_res.masked
                    if m_res.hits:
                        for hit in m_res.hits:
                            h_kind = str(hit.get("category") or "SENSITIVE").upper()
                            h_tok = str(hit.get("token") or "")
                            if not h_tok:
                                continue
                            hit_summary[h_kind] = hit_summary.get(h_kind, 0) + 1
                            det = detections_by_token.setdefault(
                                h_tok,
                                {
                                    "token": h_tok,
                                    "category": h_kind,
                                    "detector": str(hit.get("detector") or "masking_pipeline"),
                                    "locations": [],
                                    "count": 0,
                                },
                            )
                            det["count"] += 1
                            if len(det["locations"]) < 20:
                                det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                        first_tok = str(m_res.hits[0].get("token") or "")
                        changed_fields.append({"column": audit_col, "token": first_tok, "masked": m_res.masked})
                elif (isinstance(val, int) and not isinstance(val, bool)) or (
                    isinstance(val, float) and val.is_integer() and abs(val) < 1e20
                ):
                    num_str = str(int(val))
                    numeric_kind: str | None = None
                    if _RE_NUMERIC_CN_PHONE.fullmatch(num_str):
                        numeric_kind = "PHONE"
                    elif len(num_str) >= 15 and _luhn_valid(num_str):
                        numeric_kind = "BANK_CARD"
                    if numeric_kind is not None and not _is_allowed(num_str):
                        token = state.vault.register(numeric_kind, num_str, dataset_id=ds.dataset_id)
                        out_row[display_col] = token
                        hit_summary[numeric_kind] = hit_summary.get(numeric_kind, 0) + 1
                        det = detections_by_token.setdefault(
                            token,
                            {
                                "token": token,
                                "category": numeric_kind,
                                "detector": f"numeric_pii:{numeric_kind}",
                                "locations": [],
                                "count": 0,
                            },
                        )
                        det["count"] += 1
                        if len(det["locations"]) < 20:
                            det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                        changed_fields.append({"column": audit_col, "token": token, "masked": token})
                    else:
                        out_row[display_col] = val
                else:
                    out_row[display_col] = val

            masked_rows.append(out_row)
            if changed_fields and len(diff_blocks) < 10:
                diff_blocks.append({"sheet": ds.filename, "row": row_idx + 1, "fields": changed_fields})

        audit_detections = [
            AuditDetectionEntry(
                token=d["token"],
                category=d["category"],
                detector=d["detector"],
                locations=d["locations"],
                count=d["count"],
                allowed=False,
            )
            for d in detections_by_token.values()
        ]
        total_hits = sum(hit_summary.values())
        record_id = new_record_id()
        if audit_detections:
            state.vault.pin_batch(record_id, [d.token for d in audit_detections])

        audit_sql = sanitize_sql_for_audit(q_res.normalized_sql, dialect="postgres")
        audit_columns = _sanitize_audit_columns(safe_columns, dialect="postgres")
        audit_masked_columns = {
            _sanitize_audit_column_name(col, dialect="postgres"): kind
            for col, kind in masked_columns_summary.items()
        }

        audit_rec = AuditRecord(
            record_id=record_id,
            source="xlsx",
            dataset_id=ds.dataset_id,
            target_name=f"{ds.filename} · xlsx_query_masked",
            agent=payload.agent,
            policy_version=state.config.masking_rules.policy_version,
            tier=ds.tier,
            status="masked",
            summary=f"xlsx_query_masked · {len(masked_rows)} 行 · 脱敏 {total_hits} 处",
            steps=[
                FlowStep(step=1, label="本地只读查询", detail=f"{ds.filename} · {len(masked_rows)} 行", status="done"),
                FlowStep(
                    step=2,
                    label=f"发现 {len(audit_detections)} 个敏感值",
                    detail=f"列谱继承 + 5 层脱敏 · {q_res.duration_ms}ms",
                    status="done",
                ),
                FlowStep(step=3, label=f"脱敏 {total_hits} 处", detail="60-bit 可逆占位 / 区间", status="done"),
                FlowStep(step=4, label="发给模型", detail=f"{payload.agent} · 仅 {len(masked_rows)} 行脱敏结果", status="done"),
                FlowStep(step=5, label="原表留本机", detail="明文仅驻留本机内存", status="done"),
            ],
            total_masked_count=total_hits,
            category_counts=dict(hit_summary),
            detections=audit_detections,
            metadata={
                "tool": "xlsx_query_masked",
                "dataset_id": ds.dataset_id,
                "sql": audit_sql,
                "columns": audit_columns,
                "masked_columns": audit_masked_columns,
                "row_count": len(masked_rows),
                "truncated": q_res.truncated,
                "duration_ms": q_res.duration_ms,
                "diff_blocks": diff_blocks,
            },
        )
        audit_rec.recompute_counts()
        state.audit_store.create_record(audit_rec)

        return {
            "datasetId": ds.dataset_id,
            "columns": safe_columns,
            "rows": masked_rows[:MAX_MASKED_QUERY_ROWS],
            "rowCount": len(masked_rows),
            "truncated": q_res.truncated,
            "maskedColumns": masked_columns_summary,
            "hitSummary": hit_summary,
            "recordId": record_id,
            "durationMs": q_res.duration_ms,
        }

    @router.post("/tools/xlsx_export_xlsx")
    def bridge_xlsx_export_xlsx(
        payload: XlsxExportXlsxToolRequest,
        request: Request,
        _role: Any = Depends(bridge_auth),
    ) -> dict[str, Any]:
        state = _get_daemon_state(request)
        runner = _get_duckdb_runner(request)

        ds = state.get_dataset(payload.dataset_id)
        if ds is None or not ds.duckdb_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "dataset_not_found", "message": f"Dataset '{payload.dataset_id}' not found"},
            )

        safe_filename = _sanitize_export_filename(payload.output_name)
        raw_sheet = str((payload.sheet_spec or {}).get("sheet_name") or (payload.sheet_spec or {}).get("title") or "Export")
        sheet_title = re.sub(r"[\[\]:*?/\\]", "_", raw_sheet.strip())[:31] or "Export"

        state.config.vault_exports_dir.mkdir(parents=True, exist_ok=True)
        export_id = f"exp_{secrets.token_hex(8)}"
        export_path = state.config.vault_exports_dir / f"{export_id}.xlsx"

        try:
            exp_res = runner.export_query_to_xlsx(
                dataset_id=ds.dataset_id,
                duckdb_sql=payload.sql,
                export_path=export_path,
                sheet_name=sheet_title,
                duckdb_path=ds.duckdb_path,
            )
        except EngineError as exc:
            _raise_for_engine_error(exc)

        columns = list(exp_res.columns)
        _, _, known_base_cols = _build_dataset_sql_context(ds)
        safe_export_columns = _sanitize_output_columns(columns, dialect="postgres", known_base_columns=known_base_cols)
        audit_sql = sanitize_sql_for_audit(exp_res.normalized_sql, dialect="postgres")
        audit_columns = _sanitize_audit_columns(safe_export_columns, dialect="postgres")
        record_id = new_record_id()

        state.register_export(
            ExportRecord(
                export_id=export_id,
                connection=f"{ds.filename} ({ds.dataset_id})",
                file_path=export_path,
                download_filename=safe_filename,
                row_count=exp_res.row_count,
                columns=columns,
                duration_ms=float(exp_res.duration_ms),
                audit_record_id=record_id,
            )
        )

        model_payload = {
            "ok": True,
            "exportId": export_id,
            "datasetId": ds.dataset_id,
            "outputName": safe_filename,
            "sheetName": exp_res.sheet_name,
            "rowCount": exp_res.row_count,
            "columns": safe_export_columns,
            "durationMs": exp_res.duration_ms,
        }
        state.audit_store.create_record(
            AuditRecord(
                record_id=record_id,
                source="xlsx",
                dataset_id=ds.dataset_id,
                export_id=export_id,
                target_name=f"{ds.filename} · {safe_filename}",
                agent=payload.agent,
                policy_version=state.config.masking_rules.policy_version,
                tier=ds.tier,
                status="export_ready",
                summary=f"xlsx_export_xlsx · {exp_res.row_count} 行 · 0 字节出网",
                steps=[
                    FlowStep(step=1, label="本地转换", detail=f"{ds.filename} · {exp_res.row_count} 行", status="done"),
                    FlowStep(step=2, label="全列隔离", detail=f"不进入模型上下文 · {exp_res.duration_ms}ms", status="done"),
                    FlowStep(step=3, label="本机写表", detail=safe_filename, status="done"),
                    FlowStep(step=4, label="仅回摘要", detail=f"{payload.agent} 只收到行数与列名", status="done"),
                    FlowStep(step=5, label="全端可下载", detail="一次性票据单源流式下载", status="done"),
                ],
                metadata={
                    "tool": "xlsx_export_xlsx",
                    "dataset_id": ds.dataset_id,
                    "sql": audit_sql,
                    "output_name": safe_filename,
                    "sheet_name": exp_res.sheet_name,
                    "columns": audit_columns,
                    "row_count": exp_res.row_count,
                    "duration_ms": exp_res.duration_ms,
                    "model_payload": {**model_payload, "columns": audit_columns},
                },
            )
        )

        # Strict FR-2 whitelist: opaque exportId ONLY (zero disk paths, zero capability URLs).
        return model_payload

    return router


# ---------------------------------------------------------------------------
# FastAPI Registration Entrypoints (consumed by daemon.create_app)
# ---------------------------------------------------------------------------


def register_panel_routes(
    app: FastAPI,
    *,
    require_panel_auth: Callable[..., Any] | None = None,
) -> None:
    if getattr(app.state, "_panel_routes_mounted", False):
        return
    has_health = any(getattr(r, "path", None) == "/health" for r in app.routes)
    app.include_router(
        create_panel_router(
            require_panel_auth=require_panel_auth,
            include_health=not has_health,
        )
    )
    app.state._panel_routes_mounted = True


def register_bridge_routes(
    app: FastAPI,
    *,
    require_bridge_auth: Callable[..., Any] | None = None,
) -> None:
    if getattr(app.state, "_bridge_routes_mounted", False):
        return
    app.include_router(create_bridge_router(require_bridge_auth=require_bridge_auth))
    app.state._bridge_routes_mounted = True


panel_router = create_panel_router()
bridge_router = create_bridge_router()
router = panel_router
