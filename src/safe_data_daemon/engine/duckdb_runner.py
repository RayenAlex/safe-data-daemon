"""Bounded .xlsx ingest, Dummy Twin synthesizer, and Phase 1 offline DuckDB runner.

Implements Milestone 1 core engine responsibilities:
1. Strict `.xlsx`-only bounded ingest (rejects `.xls`/`.csv`/`.xlsm`, enforces
   file size, zip inflation ratio, entry count, row/col/cell/length caps,
   flattens merged cells via openpyxl, detects missing formula cache, and
   loads sheets into isolated `vault/staging/<dataset_id>.duckdb` as `raw_<sheet>`).
2. Sensitive column inference and pure-synthetic Dummy Twin generation (5-10
   rows preserving types, length distribution, null rate, enum cardinality,
   and Shape Mode formats). Under L1, strictly 0 real-remark samples; under
   explicitly authorized L2, <= 5 five-layer-masked remark samples (Fail-Closed).
3. Phase 1 pure network-less DuckDB execution (`enable_external_access=false`,
   zero Python UDFs, read-only access to `raw_<sheet>`), `NULLIF(regexp_extract(...), '')`
   enforcement, persistent `staging_unmatched_<run_id>` materialization (never
   `TEMP TABLE`), and frozen `staging_<staging_id>` tables with immutable
   SHA-256 `staging_hash` and deterministic `commit_id = sha256(staging_id + ":" + staging_hash)`.
"""

from __future__ import annotations

import datetime as _dt
import decimal as _decimal
import hashlib
import json
import math
import os
import random
import re
import secrets
import statistics
import threading
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence

import duckdb
import openpyxl

from ..masking.amount_rules import uscc_ok
from .sdc_reporter import (
    DEFAULT_SDC_K,
    MIN_SDC_K,
    ColumnConstraint,
    SdcReport,
    validate_rows_against_schema,
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class EngineError(Exception):
    """Base error for engine operations."""

    def __init__(self, message: str, *, code: str = "ENGINE_ERROR") -> None:
        super().__init__(message)
        self.code = code


class IngestError(EngineError):
    """Base error for `.xlsx` ingest failures."""


class UnsupportedFormatError(IngestError):
    """Raised when an input file is not a valid macro-free `.xlsx` workbook."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="UNSUPPORTED_FORMAT")


class IngestLimitError(IngestError):
    """Raised when an `.xlsx` file or query exceeds safety bounds."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="INGEST_LIMIT_EXCEEDED")


class PolicyViolationError(EngineError):
    """Raised when an operation violates L1/L2 tier boundaries."""


class L1PolicyViolationError(PolicyViolationError):
    """Raised when an L1 dataset attempts an L2-only action."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="L1_POLICY_VIOLATION")


class L2FailClosedError(PolicyViolationError):
    """Raised when required L2 5-layer masking is unavailable or fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="L2_FAIL_CLOSED")


class SqlValidationError(EngineError):
    """Raised when agent SQL violates read-only sandbox rules."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="SQL_VALIDATION_ERROR")


class PipelineExecutionError(EngineError):
    """Raised when Phase 1 DuckDB execution or staging fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="PIPELINE_EXECUTION_ERROR")


# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

DatasetMode = Literal["L1", "L2"]
ExecMode = Literal["test_dummy", "stage_real"]
WriteMode = Literal["insert", "upsert"]

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")

_RE_OPAQUE_DATASET_ID = re.compile(r"^ds_[a-f0-9]{8,32}$")
_RE_OPAQUE_STAGING_ID = re.compile(r"^stg_[a-f0-9]{8,32}$")
_RE_OPAQUE_RUN_ID = re.compile(r"^run_[a-f0-9]{8,32}$")
_RE_SAFE_IDENT_STRIP = re.compile(r"[^\w\u4e00-\u9fff]+", re.UNICODE)

_FORBIDDEN_SQL_KEYWORDS = frozenset(
    {
        "attach",
        "detach",
        "copy",
        "export",
        "import",
        "load",
        "install",
        "pragma",
        "set",
        "reset",
        "call",
        "create",
        "drop",
        "alter",
        "insert",
        "update",
        "delete",
        "merge",
        "truncate",
        "vacuum",
        "checkpoint",
        "use",
        "exec",
        "execute",
        "prepare",
        "deallocate",
        "grant",
        "revoke",
        "describe",
        "summarize",
        "begin",
        "commit",
        "rollback",
    }
)

_FORBIDDEN_SQL_FUNCTIONS = frozenset(
    {
        "read_csv",
        "read_csv_auto",
        "csv_scan",
        "read_parquet",
        "parquet_scan",
        "parquet_metadata",
        "parquet_schema",
        "read_json",
        "read_json_auto",
        "read_ndjson",
        "read_ndjson_auto",
        "read_xlsx",
        "st_read",
        "read_text",
        "read_blob",
        "glob",
        "http_get",
        "postgres_scan",
        "postgres_query",
        "mysql_scan",
        "mysql_query",
        "sqlite_scan",
        "iceberg_scan",
        "delta_scan",
        "duckdb_secrets",
        "duckdb_extensions",
        "duckdb_settings",
        "duckdb_databases",
        "duckdb_tables",
        "duckdb_views",
        "duckdb_columns",
        "duckdb_schemas",
        "duckdb_functions",
        "duckdb_temporary_files",
        "pragma_database_list",
        "pragma_table_info",
        "pragma_storage_info",
        "pragma_version",
        "current_setting",
        "getenv",
        "which_secret",
    }
)


class SensitivityKind(str, Enum):
    """Sensitive column categories inferred during ingest."""

    SECRET = "SECRET"
    PERSON = "PERSON"
    PHONE = "PHONE"
    ID_CARD = "ID_CARD"
    IDENTIFIER = "IDENTIFIER"
    BANK_CARD = "BANK_CARD"
    EMAIL = "EMAIL"
    ORG = "ORG"
    AMOUNT = "AMOUNT"
    ADDRESS = "ADDRESS"
    REMARK = "REMARK"


@dataclass(frozen=True, slots=True)
class IngestLimits:
    """Safety bounds enforced during `.xlsx` ingestion."""

    max_file_size_bytes: int = 50 * 1024 * 1024
    max_uncompressed_bytes: int = 250 * 1024 * 1024
    max_zip_inflation_ratio: float = 100.0
    max_zip_entries: int = 2_000
    max_sheets: int = 50
    max_rows_per_sheet: int = 200_000
    max_columns_per_sheet: int = 500
    max_total_cells: int = 2_000_000
    max_cell_length: int = 32_767

    @classmethod
    def from_config(cls, cfg: Any) -> IngestLimits:
        """Build IngestLimits from a daemon XlsxLimitsConfig or compatible object."""
        return cls(
            max_file_size_bytes=int(getattr(cfg, "max_file_size_bytes", cls.max_file_size_bytes)),
            max_uncompressed_bytes=int(
                getattr(cfg, "max_uncompressed_bytes", cls.max_uncompressed_bytes)
            ),
            max_zip_inflation_ratio=float(
                getattr(cfg, "max_zip_inflation_ratio", cls.max_zip_inflation_ratio)
            ),
            max_rows_per_sheet=int(
                getattr(cfg, "max_rows", getattr(cfg, "max_rows_per_sheet", cls.max_rows_per_sheet))
            ),
            max_columns_per_sheet=int(
                getattr(
                    cfg,
                    "max_cols",
                    getattr(cfg, "max_columns_per_sheet", cls.max_columns_per_sheet),
                )
            ),
            max_total_cells=int(
                getattr(cfg, "max_cells", getattr(cfg, "max_total_cells", cls.max_total_cells))
            ),
            max_cell_length=int(
                getattr(cfg, "max_cell_chars", getattr(cfg, "max_cell_length", cls.max_cell_length))
            ),
        )


@dataclass(frozen=True, slots=True)
class IngestWarning:
    """Privacy-safe warning emitted during workbook ingestion."""

    code: str
    sheet: str
    message: str
    count: int = 0
    columns: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "sheet": self.sheet,
            "message": self.message,
            "count": self.count,
            "columns": list(self.columns),
        }


@dataclass(frozen=True, slots=True)
class ColumnProfile:
    """Statistical, shape, and sensitivity profile of one column (zero raw values)."""

    name: str
    original_header: str
    duckdb_type: str
    non_null_count: int
    null_count: int
    null_rate: float
    distinct_count: int
    is_enum_like: bool
    enum_cardinality: int | None
    min_length: int | None
    median_length: int | None
    max_length: int | None
    dominant_shape: str | None
    script_kind: str
    numeric_scale: dict[str, Any] | None
    date_shape: str | None
    sensitivity: SensitivityKind | None
    sensitivity_confidence: float
    sensitivity_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "originalHeader": self.original_header,
            "type": self.duckdb_type,
            "nonNullCount": self.non_null_count,
            "nullCount": self.null_count,
            "nullRate": round(self.null_rate, 4),
            "distinctCount": self.distinct_count,
            "isEnumLike": self.is_enum_like,
            "enumCardinality": self.enum_cardinality,
            "length": {
                "min": self.min_length,
                "median": self.median_length,
                "max": self.max_length,
            },
            "dominantShape": self.dominant_shape,
            "dateShape": self.date_shape,
            "sensitivity": self.sensitivity.value if self.sensitivity else None,
            "sensitivityConfidence": round(self.sensitivity_confidence, 2),
            "sensitivityReasons": list(self.sensitivity_reasons),
        }


@dataclass(frozen=True, slots=True)
class SheetMetadata:
    """Safe structural metadata for one ingested worksheet."""

    original_sheet_name: str
    table_name: str
    row_count: int
    column_count: int
    sheet_state: str
    is_hidden: bool
    merged_cell_ranges: int
    missing_formula_cache_count: int
    columns: tuple[ColumnProfile, ...]
    warnings: tuple[IngestWarning, ...] = ()

    @property
    def sensitive_columns(self) -> tuple[ColumnProfile, ...]:
        return tuple(col for col in self.columns if col.sensitivity is not None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sheetName": self.original_sheet_name,
            "tableName": self.table_name,
            "rowCount": self.row_count,
            "columnCount": self.column_count,
            "sheetState": self.sheet_state,
            "isHidden": self.is_hidden,
            "mergedCellRanges": self.merged_cell_ranges,
            "missingFormulaCacheCount": self.missing_formula_cache_count,
            "columns": [col.to_dict() for col in self.columns],
            "sensitiveColumns": [
                {
                    "name": col.name,
                    "kind": col.sensitivity.value,
                    "confidence": round(col.sensitivity_confidence, 2),
                }
                for col in self.columns
                if col.sensitivity is not None
            ],
            "warnings": [w.to_dict() for w in self.warnings],
        }


@dataclass(frozen=True, slots=True)
class DatasetIngestResult:
    """Result of bounded `.xlsx` ingestion into isolated Vault DuckDB."""

    dataset_id: str
    mode: DatasetMode
    sheets: tuple[SheetMetadata, ...]
    total_rows: int
    total_cells: int
    warnings: tuple[IngestWarning, ...]
    # Internal daemon-only path; NEVER included in to_safe_dict().
    duckdb_path: Path

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "datasetId": self.dataset_id,
            "mode": self.mode,
            "totalRows": self.total_rows,
            "totalCells": self.total_cells,
            "sheets": [sheet.to_dict() for sheet in self.sheets],
            "warnings": [w.to_dict() for w in self.warnings],
        }


@dataclass(frozen=True, slots=True)
class DummyInspectionResult:
    """Result of `xlsx_inspect_dummy` safe for P-LLM consumption."""

    dataset_id: str
    mode: DatasetMode
    sheets: tuple[SheetMetadata, ...]
    dummy_rows: dict[str, list[dict[str, Any]]]
    masked_remark_samples: tuple[dict[str, Any], ...] = ()

    def to_mcp_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "datasetId": self.dataset_id,
            "mode": self.mode,
            "sheets": [sheet.to_dict() for sheet in self.sheets],
            "dummyRows": self.dummy_rows,
        }
        if self.mode == "L2" and self.masked_remark_samples:
            payload["maskedRemarkSamples"] = list(self.masked_remark_samples)
        else:
            payload["maskedRemarkSamples"] = []
        return payload


@dataclass(frozen=True, slots=True)
class L2ExtractSpec:
    """Specification of columns to cascade to Phase 2 L2 Q-LLM extraction."""

    source_table: str
    source_column: str
    target_columns: tuple[str, ...]
    row_id_column: str = "row_id"


@dataclass(frozen=True, slots=True)
class NormalizedSql:
    """Validated and normalized Phase 1 SQL statement."""

    sql: str
    rewritten_regexp_extract_count: int


@dataclass(frozen=True, slots=True)
class PipelineStats:
    """Execution metrics returned by `xlsx_run_pipeline`."""

    total_rows: int
    insert_count: int
    update_count: int
    regex_hit_rate: float
    qllm_calls: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "totalRows": self.total_rows,
            "insertCount": self.insert_count,
            "updateCount": self.update_count,
            "regexHitRate": round(self.regex_hit_rate, 4),
            "qllmCalls": self.qllm_calls,
        }


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """Result of Phase 1 `xlsx_run_pipeline` execution."""

    exec_mode: ExecMode
    dataset_id: str
    staging_id: str | None
    staging_hash: str | None
    commit_id: str | None
    stats: PipelineStats
    sdc_report: SdcReport
    output_columns: tuple[str, ...]
    # Internal daemon-side metadata (excluded from MCP output).
    staging_table: str | None = None
    unmatched_table: str | None = None
    run_id: str | None = None
    unmatched_count: int = 0
    rewritten_regexp_extract_count: int = 0

    def to_mcp_dict(self) -> dict[str, Any]:
        """Strict FR-2 MCP return whitelist: opaque IDs only, zero URLs/paths/raw rows."""
        return {
            "stagingId": self.staging_id,
            "stagingHash": self.staging_hash,
            "stats": self.stats.to_dict(),
            "sdcErrorClusters": self.sdc_report.to_mcp_clusters(),
        }


@dataclass(frozen=True, slots=True)
class FrozenStagingSnapshot:
    """Frozen staging table metadata and integrity digest."""

    staging_id: str
    staging_table: str
    staging_hash: str
    commit_id: str
    columns: tuple[str, ...]
    row_count: int


@dataclass(frozen=True, slots=True)
class ReadOnlyQueryResult:
    """Bounded read-only DuckDB query result over a dataset's raw_* tables."""

    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    truncated: bool
    duration_ms: int
    normalized_sql: str
    raw_tables: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class XlsxExportQueryResult:
    """Result of streaming a read-only DuckDB query directly to an `.xlsx` export file."""

    columns: tuple[str, ...]
    row_count: int
    sheet_name: str
    duration_ms: int
    normalized_sql: str
    raw_tables: tuple[str, ...]


# ---------------------------------------------------------------------------
# Opaque ID, Identifier & Canonical Hash Helpers
# ---------------------------------------------------------------------------


def generate_dataset_id() -> str:
    return f"ds_{secrets.token_hex(8)}"


def generate_staging_id() -> str:
    return f"stg_{secrets.token_hex(8)}"


def generate_run_id() -> str:
    return f"run_{secrets.token_hex(8)}"


def validate_opaque_id(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not pattern.match(value):
        raise EngineError(f"Invalid {label}: {value!r}", code="INVALID_ID")
    return value


def quote_ident(identifier: str) -> str:
    """Safely double-quote a DuckDB SQL identifier."""
    return '"' + identifier.replace('"', '""') + '"'


def sanitize_sheet_table_name(sheet_name: str, existing: set[str], index: int) -> str:
    """Convert an Excel worksheet name into a safe `raw_<sheet>` DuckDB table name."""
    cleaned = _RE_SAFE_IDENT_STRIP.sub("_", sheet_name.strip()).strip("_")
    if not cleaned:
        cleaned = f"sheet_{index}"
    if cleaned[0].isdigit():
        cleaned = f"s_{cleaned}"
    base = f"raw_{cleaned[:56]}"
    candidate = base
    suffix = 2
    while candidate.lower() in existing:
        candidate = f"{base}_{suffix}"
        suffix += 1
    existing.add(candidate.lower())
    return candidate


def _canonicalize_cell(value: Any) -> list[Any]:
    """Produce a type-tagged JSON-serializable representation for deterministic hashing."""
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", value]
    if isinstance(value, float):
        if math.isnan(value):
            return ["float", "NaN"]
        if value == 0.0:
            return ["float", "0.0"]
        return ["float", repr(value)]
    if isinstance(value, _decimal.Decimal):
        if value.is_nan():
            return ["decimal", "NaN"]
        return ["decimal", format(value.normalize(), "f")]
    if isinstance(value, _dt.datetime):
        return ["datetime", value.isoformat()]
    if isinstance(value, _dt.date):
        return ["date", value.isoformat()]
    if isinstance(value, _dt.time):
        return ["time", value.isoformat()]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ["bytes", bytes(value).hex()]
    if isinstance(value, str):
        return ["str", value]
    return ["repr", str(value)]


def compute_staging_hash(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
) -> str:
    """Compute an immutable SHA-256 hash over schema and ordered row contents."""
    hasher = hashlib.sha256()
    header_payload = json.dumps(
        {"v": 1, "columns": list(columns)},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    hasher.update(header_payload)
    hasher.update(b"\n")
    for row in rows:
        encoded = json.dumps(
            [_canonicalize_cell(cell) for cell in row],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        hasher.update(encoded)
        hasher.update(b"\n")
    return hasher.hexdigest()


def compute_commit_id(staging_id: str, staging_hash: str) -> str:
    """Compute deterministic idempotency key `sha256(staging_id + ":" + staging_hash)`."""
    validate_opaque_id(staging_id, _RE_OPAQUE_STAGING_ID, "staging_id")
    if not re.fullmatch(r"[a-f0-9]{64}", staging_hash):
        raise EngineError("Invalid staging_hash format", code="INVALID_HASH")
    return hashlib.sha256(f"{staging_id}:{staging_hash}".encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Checksum & Sensitive Column Inference Helpers
# ---------------------------------------------------------------------------

_RE_CN_MOBILE = re.compile(r"^(?:\+?86[- ]?)?1[3-9]\d{9}$")
_RE_CN_MOBILE_SEP = re.compile(r"^(?:\+?86[- ]?)?1[3-9]\d{2}[- ]\d{4}[- ]\d{4}$")
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_RE_CN_ID_18 = re.compile(r"^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]$")
_RE_FOOD_LICENSE = re.compile(r"^SC\d{14}$")
_RE_STRUCTURED_CODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{3,}[A-Za-z0-9]$")
_RE_DIGITS_ONLY = re.compile(r"^\d+$")
_RE_CARD_DIGITS = re.compile(r"^[\d -]{13,25}$")
_RE_AMOUNT_STR = re.compile(
    r"^(?:[¥￥$€£]\s*[-+]?[\d,]+(?:\.\d+)?|[-+]?[\d,]+(?:\.\d+)?\s*(?:万元?|亿元?|元|块|k|K|万|亿)|[一二三四五六七八九十零百千万亿两]+(?:万|千|百|亿)[一二三四五六七八九十零百千万亿两元块]*)$"
)
_RE_CJK = re.compile(r"[\u4e00-\u9fff]")
_RE_LATIN = re.compile(r"[A-Za-z]")
_RE_ORG_SUFFIX = re.compile(
    r"(?:有限公司|有限责任公司|股份有限公司|集团有限公司|集团|科技|实业|贸易|信息|咨询|工作室|事务所|银行|支行|分行|合作社|中心|研究院)$"
)
_RE_ADDR_TOKENS = re.compile(r"(?:省|市|区|县|镇|乡|街道|大道|路|街|巷|弄|号|栋|单元|室|楼|广场|园区)")

_RE_DATE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("YYYY-MM-DD", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("YYYY/MM/DD", re.compile(r"^\d{4}/\d{2}/\d{2}$")),
    ("YYYY.MM.DD", re.compile(r"^\d{4}\.\d{2}\.\d{2}$")),
    ("YYYY年M月D日", re.compile(r"^\d{4}年\d{1,2}月\d{1,2}日$")),
    ("YYYYMMDD", re.compile(r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")),
)

_IDENTIFIER_HEADER_KEYWORDS: tuple[str, ...] = (
    "统一社会信用代码",
    "社会信用代码",
    "信用代码",
    "许可证号",
    "许可证编号",
    "许可编号",
    "证照号",
    "证照编号",
    "备案号",
    "备案编号",
    "营业执照",
    "执照号",
    "注册号",
    "登记号",
    "风险记录id",
    "公权力风险id",
    "风险流水号",
    "风险id",
    "流水号",
    "机关代码",
    "区划代码",
    "行政区划",
    "组织机构代码",
    "纳税人识别号",
    "税务登记号",
    "license_no",
    "license_num",
    "license_number",
    "license_code",
    "license_id",
    "permit_no",
    "permit_num",
    "permit_number",
    "permit_code",
    "permit_id",
    "credit_code",
    "social_credit_code",
    "uscc",
    "org_code",
    "agency_code",
    "region_code",
    "area_code",
    "division_code",
    "admin_code",
    "record_id",
    "risk_id",
    "serial_no",
    "serial_num",
    "serial_number",
    "registration_no",
    "reg_no",
    "filing_no",
    "taxpayer_id",
    "tax_id",
    "business_license",
)

# Priority-ordered header keyword rules so compound Chinese/English headers
# (e.g. 邮箱地址 -> EMAIL, 客户公司名称 -> ORG, 联系电话 -> PHONE) resolve cleanly.
_HEADER_RULES: tuple[tuple[SensitivityKind, tuple[str, ...]], ...] = (
    (
        SensitivityKind.SECRET,
        (
            "密钥",
            "私钥",
            "密码",
            "口令",
            "凭证",
            "apikey",
            "api_key",
            "secret_key",
            "secretkey",
            "access_key",
            "accesskey",
            "private_key",
            "privatekey",
            "auth_key",
            "authkey",
            "access_token",
            "auth_token",
            "refresh_token",
            "bearer_token",
            "session_token",
            "api_token",
            "secret",
            "password",
            "passwd",
            "credential",
        ),
    ),
    (
        SensitivityKind.EMAIL,
        ("邮箱", "电子邮箱", "邮件", "email", "e-mail", "e_mail", "mail_addr"),
    ),
    (
        SensitivityKind.ID_CARD,
        (
            "身份证",
            "证件号",
            "证件号码",
            "身份证号",
            "护照",
            "id_card",
            "idcard",
            "id_number",
            "national_id",
            "citizen_id",
            "ssn",
            "passport",
        ),
    ),
    (
        SensitivityKind.BANK_CARD,
        (
            "银行卡",
            "银行账号",
            "收款账号",
            "付款账号",
            "开户账号",
            "卡号",
            "bank_card",
            "bankcard",
            "bank_account",
            "card_no",
            "card_number",
            "account_no",
            "account_number",
            "iban",
        ),
    ),
    (
        SensitivityKind.PHONE,
        (
            "手机",
            "手机号",
            "手机号码",
            "联系电话",
            "电话",
            "座机",
            "联系方式",
            "mobile",
            "phone",
            "telephone",
            "tel",
            "cell",
            "contact_phone",
        ),
    ),
    (
        SensitivityKind.IDENTIFIER,
        _IDENTIFIER_HEADER_KEYWORDS,
    ),
    (
        SensitivityKind.REMARK,
        (
            "备注",
            "说明",
            "描述",
            "跟进",
            "沟通记录",
            "附注",
            "详情",
            "摘要",
            "原因",
            "评语",
            "意见",
            "remark",
            "remarks",
            "note",
            "notes",
            "comment",
            "comments",
            "description",
            "memo",
        ),
    ),
    (
        SensitivityKind.ADDRESS,
        (
            "地址",
            "住址",
            "收货地址",
            "联系地址",
            "家庭住址",
            "办公地址",
            "注册地址",
            "省市区",
            "address",
            "addr",
            "street",
            "residence",
            "location",
        ),
    ),
    (
        SensitivityKind.AMOUNT,
        (
            "薪资",
            "工资",
            "薪酬",
            "月薪",
            "年薪",
            "奖金",
            "绩效",
            "税前",
            "税后",
            "金额",
            "总额",
            "回款",
            "合同额",
            "报价",
            "单价",
            "价格",
            "费用",
            "成本",
            "收入",
            "余额",
            "欠款",
            "付款",
            "salary",
            "wage",
            "payroll",
            "bonus",
            "amount",
            "price",
            "balance",
            "revenue",
            "income",
            "cost",
            "fee",
            "payment",
        ),
    ),
    (
        SensitivityKind.ORG,
        (
            "公司",
            "企业",
            "单位",
            "机构",
            "机关",
            "主体名称",
            "企业名称",
            "单位名称",
            "机构名称",
            "触发机关",
            "客户名称",
            "客户公司",
            "供应商",
            "甲方",
            "乙方",
            "买方",
            "卖方",
            "组织",
            "company",
            "org",
            "organization",
            "enterprise",
            "vendor",
            "supplier",
            "employer",
            "corp",
            "corporation",
            "client_name",
            "entity_name",
            "subject_name",
            "dept_name",
            "department",
            "agency",
            "bureau",
            "authority",
            "merchant",
        ),
    ),
    (
        SensitivityKind.PERSON,
        (
            "姓名",
            "名字",
            "联系人",
            "负责人",
            "经办人",
            "收款人",
            "付款人",
            "法人",
            "员工",
            "客户姓名",
            "申请人",
            "审批人",
            "full_name",
            "fullname",
            "person",
            "contact_name",
            "employee_name",
            "customer_name",
            "real_name",
            "owner_name",
            "first_name",
            "last_name",
            "name",
        ),
    ),
)

_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK = "10X98765432"


def _is_valid_cn_id_card(text: str) -> bool:
    if not _RE_CN_ID_18.match(text):
        return False
    total = sum(int(text[i]) * _CN_ID_WEIGHTS[i] for i in range(17))
    return _CN_ID_CHECK[total % 11] == text[17].upper()


def _cn_id_check_digit(body17: str) -> str:
    total = sum(int(body17[i]) * _CN_ID_WEIGHTS[i] for i in range(17))
    return _CN_ID_CHECK[total % 11]


def _is_luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _luhn_complete(prefix: str) -> str:
    """Append a valid Luhn check digit to a numeric prefix."""
    digits = [int(ch) for ch in prefix]
    parity = (len(digits) + 1) % 2
    checksum = 0
    for idx, d in enumerate(digits):
        val = d
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    check = (10 - (checksum % 10)) % 10
    return f"{prefix}{check}"


def _header_keyword_match(header: str) -> tuple[SensitivityKind | None, str | None]:
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", header.strip())
    normalized = snake.lower().replace(" ", "_")
    compact = re.sub(r"[\s_\-()（）/]+", "", normalized)
    tokens = [tok for tok in re.split(r"[\s_\-./()（）]+", normalized) if tok]
    for kind, keywords in _HEADER_RULES:
        for kw in keywords:
            if kw.isascii():
                kw_compact = kw.replace("_", "")
                if (
                    kw == normalized
                    or kw in tokens
                    or (len(kw_compact) >= 4 and kw_compact in compact)
                ):
                    return kind, f"header_keyword:{kw}"
            else:
                if kw in compact:
                    return kind, f"header_keyword:{kw}"
    return None, None


def match_strong_identifier_header(header: str) -> bool:
    """Return True if a column header matches the shared strong-identifier rule set."""
    if not header:
        return False
    kind, _ = _header_keyword_match(header)
    return kind == SensitivityKind.IDENTIFIER


def _detect_string_shape(text: str) -> str:
    stripped = text.strip()
    for name, pat in _RE_DATE_PATTERNS:
        if pat.match(stripped):
            return name
    if _RE_EMAIL.match(stripped):
        return "EMAIL"
    if _RE_CN_MOBILE.match(stripped) or _RE_CN_MOBILE_SEP.match(stripped):
        return "CN_PHONE"
    if _is_valid_cn_id_card(stripped):
        return "CN_ID_CARD"
    if uscc_ok(stripped):
        return "CN_USCC"
    if _RE_FOOD_LICENSE.match(stripped):
        return "CN_FOOD_LICENSE"
    if stripped.startswith(("¥", "￥")):
        return "CURRENCY_CNY"
    if stripped.startswith("$"):
        return "CURRENCY_USD"
    if re.search(r"[万亿]$", stripped) and any(ch.isdigit() for ch in stripped):
        return "AMOUNT_CN_UNIT"
    if re.fullmatch(r"[一二三四五六七八九十零百千万亿两]+", stripped) and (
        "万" in stripped or "千" in stripped or "亿" in stripped
    ):
        return "AMOUNT_CN_WORDS"
    if re.fullmatch(r"\d+(?:\.\d+)?[kK]", stripped):
        return "AMOUNT_K"
    if len(stripped) <= 20 and not _RE_CJK.search(stripped):
        out: list[str] = []
        for ch in stripped:
            if ch.isdigit():
                out.append("9")
            elif "A" <= ch <= "Z":
                out.append("A")
            elif "a" <= ch <= "z":
                out.append("a")
            elif ch in "-_/.:+ ":
                out.append(ch)
            else:
                out.append("?")
        return "".join(out)
    if _RE_CJK.search(stripped):
        return "MIXED_TEXT" if _RE_LATIN.search(stripped) else "CJK_TEXT"
    return "LATIN_TEXT"


def _infer_column_profile(
    col_name: str,
    original_header: str,
    duckdb_type: str,
    values: Sequence[Any],
) -> ColumnProfile:
    total = len(values)
    non_null = [v for v in values if v is not None and not (isinstance(v, str) and v == "")]
    non_null_count = len(non_null)
    null_count = total - non_null_count
    null_rate = (null_count / total) if total > 0 else 0.0

    distinct_values = {
        v.isoformat() if isinstance(v, (_dt.date, _dt.datetime, _dt.time)) else v
        for v in non_null
    }
    distinct_count = len(distinct_values)

    is_enum_like = False
    enum_cardinality: int | None = None
    if non_null_count >= 2 and 1 <= distinct_count <= 10:
        if distinct_count <= 5 or (distinct_count / non_null_count) <= 0.45:
            is_enum_like = True
            enum_cardinality = distinct_count

    str_values = [str(v) for v in non_null]
    if str_values:
        lengths = [len(s) for s in str_values]
        min_length: int | None = min(lengths)
        median_length: int | None = int(round(statistics.median(lengths)))
        max_length: int | None = max(lengths)
    else:
        min_length = median_length = max_length = None

    # Script & shape analysis (computed locally, zero raw values stored)
    sample_strings = str_values[:500]
    shape_counts: Counter[str] = Counter()
    date_shape_counts: Counter[str] = Counter()
    cjk_hits = 0
    latin_hits = 0
    digit_only_hits = 0

    phone_hits = 0
    id_card_hits = 0
    uscc_hits = 0
    food_license_hits = 0
    bank_card_hits = 0
    email_hits = 0
    amount_hits = 0
    org_hits = 0
    addr_hits = 0
    structured_code_hits = 0
    prose_or_space_hits = 0

    for text in sample_strings:
        stripped = text.strip()
        if not stripped:
            continue
        has_cjk = bool(_RE_CJK.search(stripped))
        has_space = any(ch.isspace() for ch in stripped)
        if has_cjk:
            cjk_hits += 1
        if has_cjk or has_space:
            prose_or_space_hits += 1
        if _RE_LATIN.search(stripped):
            latin_hits += 1
        if _RE_DIGITS_ONLY.match(stripped):
            digit_only_hits += 1

        shape = _detect_string_shape(stripped)
        shape_counts[shape] += 1
        is_date_val = False
        for dname, dpat in _RE_DATE_PATTERNS:
            if dpat.match(stripped):
                date_shape_counts[dname] += 1
                is_date_val = True
                break

        if _RE_CN_MOBILE.match(stripped) or _RE_CN_MOBILE_SEP.match(stripped):
            phone_hits += 1
        elif _is_valid_cn_id_card(stripped):
            id_card_hits += 1
        elif uscc_ok(stripped):
            uscc_hits += 1
        elif _RE_FOOD_LICENSE.match(stripped):
            food_license_hits += 1
        elif _RE_EMAIL.match(stripped):
            email_hits += 1
        elif _RE_CARD_DIGITS.match(stripped):
            digits_clean = re.sub(r"[ -]", "", stripped)
            if _is_luhn_valid(digits_clean) and not _RE_CN_MOBILE.match(digits_clean):
                bank_card_hits += 1
        elif _RE_AMOUNT_STR.match(stripped):
            amount_hits += 1

        if (
            not has_space
            and not has_cjk
            and not is_date_val
            and _RE_STRUCTURED_CODE.match(stripped)
            and any(ch.isdigit() for ch in stripped)
        ):
            structured_code_hits += 1

        if len(stripped) >= 4 and _RE_ORG_SUFFIX.search(stripped):
            org_hits += 1
        if len(stripped) >= 6 and len(_RE_ADDR_TOKENS.findall(stripped)) >= 2:
            addr_hits += 1

    sample_n = len(sample_strings)
    if sample_n == 0:
        script_kind = "empty"
    elif digit_only_hits / sample_n >= 0.8:
        script_kind = "digits"
    elif cjk_hits / sample_n >= 0.4 and latin_hits / sample_n >= 0.4:
        script_kind = "mixed"
    elif cjk_hits / sample_n >= 0.25:
        script_kind = "cjk"
    else:
        script_kind = "latin"

    dominant_shape = shape_counts.most_common(1)[0][0] if shape_counts else None
    date_shape: str | None = None
    if duckdb_type == "DATE":
        date_shape = "YYYY-MM-DD"
    elif duckdb_type == "TIMESTAMP":
        date_shape = "ISO_DATETIME"
    elif date_shape_counts:
        top_date, top_count = date_shape_counts.most_common(1)[0]
        if sample_n > 0 and top_count / sample_n >= 0.5:
            date_shape = top_date

    # Coarse order-of-magnitude numeric profile (never stores exact sensitive min/max)
    numeric_scale: dict[str, Any] | None = None
    if duckdb_type in {"BIGINT", "DOUBLE"} and non_null:
        nums = [float(v) for v in non_null if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if nums:
            has_neg = any(x < 0 for x in nums)
            has_pos = any(x > 0 for x in nums)
            sign = "mixed" if (has_neg and has_pos) else ("negative" if has_neg else "non_negative")
            abs_nonzero = [abs(x) for x in nums if x != 0]
            if abs_nonzero:
                mag_min = int(math.floor(math.log10(min(abs_nonzero))))
                mag_max = int(math.floor(math.log10(max(abs_nonzero))))
            else:
                mag_min = mag_max = 0
            decimal_places = 0
            if duckdb_type == "DOUBLE":
                for x in nums[:200]:
                    s = f"{x:.6f}".rstrip("0")
                    if "." in s:
                        decimal_places = max(decimal_places, len(s.split(".")[1]))
                decimal_places = min(decimal_places, 4)
            numeric_scale = {
                "sign": sign,
                "magnitudeMin": mag_min,
                "magnitudeMax": mag_max,
                "decimalPlaces": decimal_places,
                "isInteger": duckdb_type == "BIGINT",
            }

    # Combine header & value-pattern sensitivity inference
    reasons: list[str] = []
    header_kind, header_reason = _header_keyword_match(original_header)
    if header_reason:
        reasons.append(header_reason)

    value_kind: SensitivityKind | None = None
    value_conf = 0.0
    if sample_n > 0:
        candidates: list[tuple[SensitivityKind, float, str]] = [
            (SensitivityKind.ID_CARD, id_card_hits / sample_n, "value_pattern:cn_id_card"),
            (SensitivityKind.IDENTIFIER, uscc_hits / sample_n, "value_pattern:cn_uscc"),
            (SensitivityKind.IDENTIFIER, food_license_hits / sample_n, "value_pattern:cn_food_license"),
            (SensitivityKind.PHONE, phone_hits / sample_n, "value_pattern:cn_phone"),
            (SensitivityKind.EMAIL, email_hits / sample_n, "value_pattern:email"),
            (SensitivityKind.BANK_CARD, bank_card_hits / sample_n, "value_pattern:luhn_card"),
            (SensitivityKind.AMOUNT, amount_hits / sample_n, "value_pattern:currency_amount"),
            (SensitivityKind.ORG, org_hits / sample_n, "value_pattern:org_suffix"),
            (SensitivityKind.ADDRESS, addr_hits / sample_n, "value_pattern:cn_address"),
        ]
        for cand_kind, ratio, cand_reason in candidates:
            if ratio >= 0.5 and ratio > value_conf:
                value_kind = cand_kind
                value_conf = ratio
                reasons.append(f"{cand_reason}({int(round(ratio * 100))}%)")

        if (
            value_kind is None
            and header_kind is None
            and duckdb_type == "VARCHAR"
            and median_length is not None
            and median_length >= 12
            and (distinct_count / max(non_null_count, 1)) >= 0.5
        ):
            is_shape_code = (
                dominant_shape is not None
                and dominant_shape not in {
                    "CJK_TEXT",
                    "LATIN_TEXT",
                    "MIXED_TEXT",
                    "EMAIL",
                    "CN_PHONE",
                    "CN_ID_CARD",
                    "CN_USCC",
                    "CN_FOOD_LICENSE",
                    "CURRENCY_CNY",
                    "CURRENCY_USD",
                    "AMOUNT_CN_UNIT",
                    "AMOUNT_CN_WORDS",
                    "AMOUNT_K",
                }
                and not any(dominant_shape == dname for dname, _ in _RE_DATE_PATTERNS)
                and " " not in dominant_shape
                and "?" not in dominant_shape
                and ("9" in dominant_shape or "_" in dominant_shape or "-" in dominant_shape)
            )
            code_ratio = structured_code_hits / sample_n
            prose_ratio = prose_or_space_hits / sample_n
            if (is_shape_code and prose_ratio < 0.2) or (code_ratio >= 0.7 and prose_ratio < 0.2):
                value_kind = SensitivityKind.IDENTIFIER
                value_conf = 0.75
                reasons.append("value_pattern:structured_identifier")
            elif median_length >= 16:
                value_kind = SensitivityKind.REMARK
                value_conf = 0.65
                reasons.append("value_pattern:free_text_remark")

    # Resolve final sensitivity (heuristic ADDRESS/REMARK values must not override explicit semantic headers like ORG/PERSON)
    sensitivity: SensitivityKind | None = None
    confidence = 0.0
    _strong_value_override = value_kind is not None and value_conf >= 0.7 and not (
        header_kind is not None
        and header_kind != SensitivityKind.REMARK
        and value_kind in {SensitivityKind.ADDRESS, SensitivityKind.REMARK}
    )
    if _strong_value_override:
        sensitivity = value_kind
        confidence = min(0.99, value_conf + (0.1 if header_kind == value_kind else 0.0))
    elif header_kind is not None:
        sensitivity = header_kind
        confidence = 0.9 if value_kind == header_kind else 0.85
    elif value_kind is not None:
        sensitivity = value_kind
        confidence = value_conf

    return ColumnProfile(
        name=col_name,
        original_header=original_header,
        duckdb_type=duckdb_type,
        non_null_count=non_null_count,
        null_count=null_count,
        null_rate=null_rate,
        distinct_count=distinct_count,
        is_enum_like=is_enum_like,
        enum_cardinality=enum_cardinality,
        min_length=min_length,
        median_length=median_length,
        max_length=max_length,
        dominant_shape=dominant_shape,
        script_kind=script_kind,
        numeric_scale=numeric_scale,
        date_shape=date_shape,
        sensitivity=sensitivity,
        sensitivity_confidence=confidence,
        sensitivity_reasons=tuple(reasons),
    )


# ---------------------------------------------------------------------------
# Bounded `.xlsx` Validation & Parsing
# ---------------------------------------------------------------------------


def validate_xlsx_file(
    xlsx_path: Path,
    *,
    original_filename: str | None = None,
    limits: IngestLimits | None = None,
) -> None:
    """Validate strict `.xlsx`-only format, file bounds, and ZIP inflation ratio."""
    cfg = limits or IngestLimits()
    display_name = original_filename or xlsx_path.name
    ext = Path(display_name).suffix.lower()

    if ext != ".xlsx":
        raise UnsupportedFormatError(
            f"Only .xlsx files are supported in safe ingest; rejected extension {ext or '(none)'!r}"
        )

    if not xlsx_path.is_file():
        raise IngestError(f"Workbook file not found: {display_name}", code="FILE_NOT_FOUND")

    file_size = xlsx_path.stat().st_size
    if file_size <= 0:
        raise UnsupportedFormatError("Workbook file is empty")
    if file_size > cfg.max_file_size_bytes:
        raise IngestLimitError(
            f"Workbook size {file_size} bytes exceeds limit {cfg.max_file_size_bytes} bytes"
        )

    with xlsx_path.open("rb") as fh:
        magic = fh.read(8)

    if magic.startswith(_OLE2_MAGIC):
        raise UnsupportedFormatError(
            "OLE2 compound workbook (.xls or password-encrypted file) is not supported"
        )
    if not any(magic.startswith(prefix) for prefix in _ZIP_MAGICS):
        raise UnsupportedFormatError("File is not a valid ZIP-based .xlsx archive")

    try:
        zf = zipfile.ZipFile(xlsx_path, "r")
    except zipfile.BadZipFile as exc:
        raise UnsupportedFormatError("Corrupted or invalid .xlsx ZIP container") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > cfg.max_zip_entries:
            raise IngestLimitError(
                f"ZIP entry count {len(infos)} exceeds limit {cfg.max_zip_entries}"
            )

        member_names: set[str] = set()
        actual_uncompressed = 0

        for info in infos:
            name = info.filename
            member_names.add(name)
            normalized_parts = Path(name).parts
            if (
                name.startswith(("/", "\\"))
                or ".." in normalized_parts
                or ":" in name
            ):
                raise UnsupportedFormatError("Archive contains unsafe path traversal entry")

            lowered = name.lower()
            if "vbaproject.bin" in lowered or "vbadata.xml" in lowered:
                raise UnsupportedFormatError(
                    "Macro-enabled workbooks (.xlsm / VBA macros) are rejected"
                )

            if info.file_size > cfg.max_uncompressed_bytes:
                raise IngestLimitError("ZIP entry uncompressed size exceeds limit")

            # Stream actual decompressed bytes to defeat spoofed ZIP central directory headers.
            with zf.open(info, "r") as entry_stream:
                while True:
                    chunk = entry_stream.read(65_536)
                    if not chunk:
                        break
                    actual_uncompressed += len(chunk)
                    if actual_uncompressed > cfg.max_uncompressed_bytes:
                        raise IngestLimitError(
                            f"Uncompressed archive size exceeds limit {cfg.max_uncompressed_bytes} bytes"
                        )
                    if (actual_uncompressed / file_size) > cfg.max_zip_inflation_ratio:
                        raise IngestLimitError(
                            f"ZIP inflation ratio exceeds limit {cfg.max_zip_inflation_ratio:.1f}x"
                        )

        if "[Content_Types].xml" not in member_names or "xl/workbook.xml" not in member_names:
            raise UnsupportedFormatError(
                "ZIP archive is missing required OOXML workbook markers"
            )

        content_types = zf.read("[Content_Types].xml").decode("utf-8", errors="ignore").lower()
        if "macroenabled" in content_types:
            raise UnsupportedFormatError(
                "Macro-enabled workbook content type (.xlsm) is rejected"
            )


def _is_formula_cell_value(value: Any) -> bool:
    if isinstance(value, str) and value.startswith("="):
        return True
    type_name = type(value).__name__
    return type_name in {"ArrayFormula", "DataTableFormula"}


def _infer_duckdb_column_type(values: Sequence[Any]) -> str:
    non_null = [v for v in values if v is not None and not (isinstance(v, str) and v == "")]
    if not non_null:
        return "VARCHAR"

    saw_bool = False
    saw_int = False
    saw_float = False
    saw_date = False
    saw_datetime = False
    saw_other = False

    for v in non_null:
        if isinstance(v, bool):
            saw_bool = True
        elif isinstance(v, int):
            if -(2**63) <= v <= (2**63 - 1):
                saw_int = True
            else:
                saw_other = True
        elif isinstance(v, (float, _decimal.Decimal)):
            if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                saw_other = True
            else:
                saw_float = True
        elif isinstance(v, _dt.datetime):
            saw_datetime = True
        elif isinstance(v, _dt.date):
            saw_date = True
        else:
            saw_other = True

    if saw_other:
        return "VARCHAR"
    if saw_bool and not (saw_int or saw_float or saw_date or saw_datetime):
        return "BOOLEAN"
    if (saw_int or saw_float) and not (saw_bool or saw_date or saw_datetime):
        return "DOUBLE" if saw_float else "BIGINT"
    if (saw_date or saw_datetime) and not (saw_bool or saw_int or saw_float):
        return "TIMESTAMP" if saw_datetime else "DATE"
    return "VARCHAR"


def _coerce_value_for_duckdb(value: Any, duckdb_type: str) -> Any:
    if value is None:
        return None
    if isinstance(value, str) and value == "":
        return None
    if duckdb_type == "VARCHAR":
        if isinstance(value, _dt.datetime):
            return value.isoformat(sep=" ")
        if isinstance(value, _dt.date):
            return value.isoformat()
        return str(value)
    if duckdb_type == "BIGINT":
        return int(value)
    if duckdb_type == "DOUBLE":
        return float(value)
    if duckdb_type == "BOOLEAN":
        return bool(value)
    if duckdb_type == "DATE":
        if isinstance(value, _dt.datetime):
            return value.date()
        return value
    if duckdb_type == "TIMESTAMP":
        if isinstance(value, _dt.date) and not isinstance(value, _dt.datetime):
            return _dt.datetime(value.year, value.month, value.day)
        return value
    return value


def _deduplicate_headers(raw_headers: Sequence[Any]) -> list[tuple[str, str]]:
    """Return list of ``(column_name, original_header)`` with `row_id` reserved."""
    seen: set[str] = {"row_id"}
    result: list[tuple[str, str]] = []
    for idx, raw in enumerate(raw_headers, start=1):
        original = "" if raw is None else str(raw).strip()
        cleaned = re.sub(r"\s+", " ", original).strip()
        if not cleaned:
            cleaned = f"col_{idx}"
        base = cleaned
        if base.lower() == "row_id":
            base = "src_row_id"
        candidate = base
        suffix = 2
        while candidate.lower() in seen:
            candidate = f"{base}_{suffix}"
            suffix += 1
        seen.add(candidate.lower())
        result.append((candidate, original or candidate))
    return result


# ---------------------------------------------------------------------------
# Pure Synthetic Dummy Twin Generator (Shape Mode)
# ---------------------------------------------------------------------------

_SYNTH_CN_SURNAMES = ("甲", "乙", "丙", "丁", "戊", "己", "庚", "辛", "壬", "癸")
_SYNTH_CN_NAMES_2 = ("测甲", "试乙", "样丙", "虚丁", "拟戊", "仿己", "示庚", "例辛", "模壬", "占癸")
_SYNTH_CN_NAMES_3 = (
    "测试甲",
    "示例乙",
    "虚拟丙",
    "样本丁",
    "模拟戊",
    "演示己",
    "参考庚",
    "仿真辛",
    "样例壬",
    "占位癸",
)
_SYNTH_CN_ORGS = (
    "示例科技有限公司",
    "虚拟实业集团有限公司",
    "测试信息咨询有限公司",
    "样例数据服务有限公司",
    "模拟供应链有限公司",
    "演示商业贸易有限公司",
    "参考软件研发有限公司",
    "仿真制造工业有限公司",
    "标准工程建设有限公司",
    "通用企业管理有限公司",
)
_SYNTH_CN_ENUMS = (
    "示例项甲",
    "示例项乙",
    "示例项丙",
    "示例项丁",
    "示例项戊",
    "示例项己",
    "示例项庚",
    "示例项辛",
    "示例项壬",
    "示例项癸",
)
_SYNTH_EN_NAMES = (
    "Sample User A",
    "Synthetic Contact B",
    "Dummy Person C",
    "Example Owner D",
    "Mock Member E",
    "Preview Staff F",
    "Template Lead G",
    "Sandbox Agent H",
    "Fixture Client I",
    "Demo Analyst J",
)
_SYNTH_EN_ORGS = (
    "Example Corp 01",
    "Sample Holdings 02",
    "Synthetic Tech 03",
    "Fixture Systems 04",
    "Demo Logistics 05",
    "Preview Capital 06",
    "Template Retail 07",
    "Sandbox Labs 08",
    "Mock Ventures 09",
    "Placeholder Group 10",
)
_SYNTH_CN_AMOUNT_WORDS = (
    "一十二万五",
    "二十八万",
    "三十五万二",
    "四十一万八",
    "五十六万",
    "六十三万四",
    "七十二万",
    "八十四万六",
    "九十一万",
    "一十八万三",
)


def _pad_or_trim_synthetic(text: str, target_len: int | None, is_cjk: bool) -> str:
    if target_len is None or target_len <= 0:
        return text
    if len(text) == target_len:
        return text
    if len(text) > target_len:
        return text[: max(1, target_len)]
    filler = "示例文本" if is_cjk else " sample"
    out = text
    while len(out) < target_len:
        out += filler
    return out[:target_len]


def _synth_from_shape(shape: str, rng: random.Random, idx: int) -> str:
    chars: list[str] = []
    upper_pool = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower_pool = "abcdefghjkmnpqrstuvwxyz"
    for ch in shape:
        if ch == "9":
            chars.append(str(rng.randint(0, 9)))
        elif ch == "A":
            chars.append(upper_pool[(idx + rng.randint(0, 23)) % len(upper_pool)])
        elif ch == "a":
            chars.append(lower_pool[(idx + rng.randint(0, 22)) % len(lower_pool)])
        elif ch == "?":
            chars.append("-")
        else:
            chars.append(ch)
    return "".join(chars)


def _synth_date_string(date_shape: str, rng: random.Random, idx: int) -> str:
    base = _dt.date(2025, 1, 5) + _dt.timedelta(days=(idx * 17 + rng.randint(0, 12)) % 340)
    if date_shape == "YYYY/MM/DD":
        return base.strftime("%Y/%m/%d")
    if date_shape == "YYYY.MM.DD":
        return base.strftime("%Y.%m.%d")
    if date_shape == "YYYY年M月D日":
        return f"{base.year}年{base.month}月{base.day}日"
    if date_shape == "YYYYMMDD":
        return base.strftime("%Y%m%d")
    if date_shape == "ISO_DATETIME":
        hh = 9 + (idx % 9)
        mm = (idx * 7) % 60
        return f"{base.isoformat()} {hh:02d}:{mm:02d}:00"
    return base.isoformat()


def _synth_single_value(profile: ColumnProfile, rng: random.Random, idx: int) -> Any:
    """Synthesize a single pure-fictional value honoring type, shape, and length."""
    dtype = profile.duckdb_type

    if dtype == "BOOLEAN":
        return bool((idx + rng.randint(0, 1)) % 2 == 0)

    if dtype in {"BIGINT", "DOUBLE"}:
        if (
            dtype == "BIGINT"
            and profile.sensitivity == SensitivityKind.IDENTIFIER
            and profile.dominant_shape
            and set(profile.dominant_shape) == {"9"}
        ):
            width = len(profile.dominant_shape)
            if width == 1:
                return rng.randint(1, 9)
            return int(str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(width - 1)))
        scale = profile.numeric_scale or {
            "sign": "non_negative",
            "magnitudeMin": 1,
            "magnitudeMax": 3,
            "decimalPlaces": 2 if dtype == "DOUBLE" else 0,
            "isInteger": dtype == "BIGINT",
        }
        mag_min = int(scale.get("magnitudeMin", 1))
        mag_max = max(mag_min, int(scale.get("magnitudeMax", 3)))
        exp = rng.randint(max(-2, mag_min), min(8, mag_max))
        mantissa = rng.choice((1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.5, 5.0, 6.5, 8.0))
        val = mantissa * (10**exp)
        if scale.get("sign") == "negative" or (
            scale.get("sign") == "mixed" and idx % 3 == 0
        ):
            val = -val
        if dtype == "BIGINT":
            return int(round(val))
        dp = int(scale.get("decimalPlaces", 2))
        return round(float(val), dp)

    if dtype == "DATE":
        return _dt.date(2025, 1, 5) + _dt.timedelta(days=(idx * 19 + rng.randint(0, 10)) % 340)

    if dtype == "TIMESTAMP":
        d = _dt.date(2025, 1, 5) + _dt.timedelta(days=(idx * 19 + rng.randint(0, 10)) % 340)
        return _dt.datetime(d.year, d.month, d.day, 9 + (idx % 9), (idx * 11) % 60, 0)

    # VARCHAR / string synthesis in Shape Mode
    sens = profile.sensitivity
    is_cjk = profile.script_kind in {"cjk", "mixed"}
    target_len = profile.median_length

    if sens == SensitivityKind.SECRET:
        return f"sk-synth-{(idx + 1):04d}xxxx"

    if sens == SensitivityKind.PERSON:
        if is_cjk:
            if target_len is not None and target_len <= 2:
                return _SYNTH_CN_NAMES_2[idx % len(_SYNTH_CN_NAMES_2)]
            return _SYNTH_CN_NAMES_3[idx % len(_SYNTH_CN_NAMES_3)]
        return _SYNTH_EN_NAMES[idx % len(_SYNTH_EN_NAMES)]

    if sens == SensitivityKind.PHONE:
        seq = f"{idx + 1:04d}"
        if profile.dominant_shape and "-" in profile.dominant_shape:
            return f"138-0000-{seq}"
        if profile.dominant_shape and " " in profile.dominant_shape:
            return f"138 0000 {seq}"
        return f"1380000{seq}"

    if sens == SensitivityKind.ID_CARD:
        year = 1985 + (idx % 15)
        month = (idx % 12) + 1
        day = (idx % 25) + 1
        body17 = f"110101{year:04d}{month:02d}{day:02d}{idx + 1:03d}"
        return body17 + _cn_id_check_digit(body17)

    if sens == SensitivityKind.IDENTIFIER:
        shape = profile.dominant_shape
        if shape == "CN_USCC":
            return f"91000000MA{(idx + 1):07d}X"
        if shape == "CN_FOOD_LICENSE":
            return f"SC101000000{(idx + 1):05d}"
        if shape and shape not in {
            "CJK_TEXT",
            "LATIN_TEXT",
            "MIXED_TEXT",
            "EMAIL",
            "CN_PHONE",
            "CN_ID_CARD",
        }:
            return _synth_from_shape(shape, rng, idx)
        return f"SYN-ID-{(idx + 1):06d}"

    if sens == SensitivityKind.BANK_CARD:
        card_len = 19 if (target_len is not None and target_len >= 18) else 16
        prefix = f"622200{'0' * (card_len - 10)}{idx + 1:03d}"
        card = _luhn_complete(prefix)
        if profile.dominant_shape and " " in profile.dominant_shape:
            return " ".join(card[i : i + 4] for i in range(0, len(card), 4))
        return card

    if sens == SensitivityKind.EMAIL:
        return f"sample{idx + 1:02d}@example.invalid"

    if sens == SensitivityKind.ORG:
        if is_cjk:
            base = _SYNTH_CN_ORGS[idx % len(_SYNTH_CN_ORGS)]
            return base
        return _SYNTH_EN_ORGS[idx % len(_SYNTH_EN_ORGS)]

    if sens == SensitivityKind.AMOUNT:
        amt = (idx + 1) * 12_500 + rng.choice((0, 500, 800))
        shape = profile.dominant_shape
        if shape == "CURRENCY_CNY":
            return f"￥{amt:,.2f}"
        if shape == "CURRENCY_USD":
            return f"${amt:,.2f}"
        if shape == "AMOUNT_CN_UNIT":
            return f"{(amt / 10_000):.1f}万"
        if shape == "AMOUNT_CN_WORDS":
            return _SYNTH_CN_AMOUNT_WORDS[idx % len(_SYNTH_CN_AMOUNT_WORDS)]
        if shape == "AMOUNT_K":
            return f"{max(1, amt // 1000)}k"
        return f"{amt:.2f}"

    if sens == SensitivityKind.ADDRESS:
        if is_cjk:
            return f"示例省示例市虚拟区测试路{100 + idx + 1}号"
        return f"{100 + idx + 1} Sample Road, Example City"

    if sens == SensitivityKind.REMARK:
        if is_cjk:
            base = f"示例备注：测试事项编号{idx + 1:03d}，预计回款{(idx + 1) * 10}万，常规状态跟进。"
        else:
            base = f"Synthetic remark #{idx + 1:03d}: routine follow-up item for schema testing."
        if target_len is not None and target_len > len(base) + 8:
            return _pad_or_trim_synthetic(base, min(target_len, 120), is_cjk=is_cjk)
        return base

    # Non-sensitive VARCHAR in Shape Mode
    if profile.date_shape:
        return _synth_date_string(profile.date_shape, rng, idx)

    if profile.dominant_shape and profile.dominant_shape not in {
        "CJK_TEXT",
        "LATIN_TEXT",
        "MIXED_TEXT",
        "EMAIL",
        "CN_PHONE",
        "CN_ID_CARD",
    }:
        return _synth_from_shape(profile.dominant_shape, rng, idx)

    if is_cjk:
        base = _SYNTH_CN_ENUMS[idx % len(_SYNTH_CN_ENUMS)]
        if target_len is not None and target_len <= 16:
            return _pad_or_trim_synthetic(base, target_len, is_cjk=True)
        return base

    return f"sample_val_{idx + 1:02d}"


def synthesize_dummy_twin(
    sheet: SheetMetadata,
    *,
    dataset_id: str,
    num_rows: int = 8,
) -> list[dict[str, Any]]:
    """Synthesize 5-10 pure-fictional Dummy Twin rows matching column profiles.

    Guarantees ZERO raw cell values from the real workbook are ever copied.
    """
    if not (5 <= num_rows <= 10):
        raise ValueError(f"Dummy Twin row count must be between 5 and 10, got {num_rows}")

    seed_bytes = hashlib.sha256(
        f"dummy_twin:{dataset_id}:{sheet.table_name}".encode("utf-8")
    ).digest()
    rng = random.Random(int.from_bytes(seed_bytes[:8], "big"))

    rows: list[dict[str, Any]] = [{"row_id": i + 1} for i in range(num_rows)]

    for col in sheet.columns:
        # Compute null slot indices preserving null rate
        if col.null_rate >= 1.0:
            null_indices = set(range(num_rows))
        elif col.null_rate <= 0.0:
            null_indices = set()
        else:
            null_count = round(col.null_rate * num_rows)
            if null_count == 0 and col.null_rate >= 0.1:
                null_count = 1
            if null_count >= num_rows:
                null_count = num_rows - 1
            indices = list(range(num_rows))
            rng.shuffle(indices)
            null_indices = set(indices[:null_count])

        # Build bounded synthetic enum pool when enum-like
        enum_pool: list[Any] | None = None
        if (
            col.is_enum_like
            and col.enum_cardinality is not None
            and col.sensitivity not in {
                SensitivityKind.REMARK,
                SensitivityKind.ID_CARD,
                SensitivityKind.BANK_CARD,
                SensitivityKind.IDENTIFIER,
            }
        ):
            pool_size = max(1, min(col.enum_cardinality, num_rows))
            seen_tokens: set[Any] = set()
            pool: list[Any] = []
            attempt = 0
            while len(pool) < pool_size and attempt < pool_size * 4:
                candidate = _synth_single_value(col, rng, attempt)
                attempt += 1
                if candidate not in seen_tokens:
                    seen_tokens.add(candidate)
                    pool.append(candidate)
            if pool:
                enum_pool = pool

        non_null_pos = 0
        for row_idx in range(num_rows):
            if row_idx in null_indices:
                rows[row_idx][col.name] = None
                continue
            if enum_pool is not None:
                val = enum_pool[non_null_pos % len(enum_pool)]
            else:
                val = _synth_single_value(col, rng, row_idx)
            non_null_pos += 1
            # JSON-friendly date/datetime serialization for MCP payloads
            if isinstance(val, _dt.datetime):
                rows[row_idx][col.name] = val.isoformat(sep=" ")
            elif isinstance(val, _dt.date):
                rows[row_idx][col.name] = val.isoformat()
            else:
                rows[row_idx][col.name] = val

    return rows


# ---------------------------------------------------------------------------
# SQL Validation & NULLIF(regexp_extract(...), '') Enforcement
# ---------------------------------------------------------------------------


def _scan_sql_tokens(sql: str) -> list[tuple[str, str, int, int]]:
    """Lightweight SQL lexer yielding ``(kind, text, start, end)`` tokens."""
    tokens: list[tuple[str, str, int, int]] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        if ch.isspace():
            j = i + 1
            while j < n and sql[j].isspace():
                j += 1
            tokens.append(("WS", sql[i:j], i, j))
            i = j
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i + 2)
            j = n if j == -1 else j + 1
            tokens.append(("COMMENT", sql[i:j], i, j))
            i = j
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlValidationError("Unterminated block comment in SQL")
            j = end + 2
            tokens.append(("COMMENT", sql[i:j], i, j))
            i = j
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                raise SqlValidationError("Unterminated string literal in SQL")
            tokens.append(("STRING", sql[i:j], i, j))
            i = j
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if sql[j] == '"':
                    if j + 1 < n and sql[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                raise SqlValidationError("Unterminated quoted identifier in SQL")
            tokens.append(("QIDENT", sql[i:j], i, j))
            i = j
            continue
        if ch.isalpha() or ch == "_" or "\u4e00" <= ch <= "\u9fff":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_" or "\u4e00" <= sql[j] <= "\u9fff"):
                j += 1
            tokens.append(("IDENT", sql[i:j], i, j))
            i = j
            continue
        tokens.append(("SYM", ch, i, i + 1))
        i += 1
    return tokens


def _find_matching_paren(
    sig_tokens: Sequence[tuple[str, str, int, int]],
    open_idx: int,
) -> int:
    depth = 0
    for idx in range(open_idx, len(sig_tokens)):
        kind, text, _, _ = sig_tokens[idx]
        if kind == "SYM" and text == "(":
            depth += 1
        elif kind == "SYM" and text == ")":
            depth -= 1
            if depth == 0:
                return idx
    raise SqlValidationError("Unbalanced parentheses in SQL")


def _extract_top_level_arg_spans(
    sig_tokens: Sequence[tuple[str, str, int, int]],
    open_idx: int,
    close_idx: int,
) -> list[list[tuple[str, str, int, int]]]:
    args: list[list[tuple[str, str, int, int]]] = [[]]
    depth = 0
    bracket_depth = 0
    for idx in range(open_idx + 1, close_idx):
        tok = sig_tokens[idx]
        kind, text, _, _ = tok
        if kind == "SYM":
            if text == "(":
                depth += 1
            elif text == ")":
                depth -= 1
            elif text == "[":
                bracket_depth += 1
            elif text == "]":
                bracket_depth -= 1
            elif text == "," and depth == 0 and bracket_depth == 0:
                args.append([])
                continue
        args[-1].append(tok)
    return args


def _rewrite_regexp_extract_nullif(sql: str) -> tuple[str, int]:
    """Wrap bare `regexp_extract(...)` calls with `NULLIF(..., '')`.

    DuckDB's `regexp_extract` returns `''` instead of `NULL` on miss, which
    silently short-circuits `COALESCE(...)` and `IS NULL` unmatched checks.
    Already-wrapped calls and struct-returning list-arg variants are preserved.
    """
    rewritten_count = 0
    current = sql

    # Iterative pass handles nested regexp_extract calls cleanly.
    while True:
        tokens = _scan_sql_tokens(current)
        sig = [t for t in tokens if t[0] not in {"WS", "COMMENT"}]
        replacement: tuple[int, int, str] | None = None

        for idx, tok in enumerate(sig):
            kind, text, start, _ = tok
            if kind != "IDENT" or text.lower() != "regexp_extract":
                continue
            if idx + 1 >= len(sig) or sig[idx + 1][0] != "SYM" or sig[idx + 1][1] != "(":
                continue

            close_idx = _find_matching_paren(sig, idx + 1)
            end_pos = sig[close_idx][3]

            # Skip if already immediately wrapped in NULLIF(regexp_extract(...), '')
            if (
                idx >= 2
                and sig[idx - 1][0] == "SYM"
                and sig[idx - 1][1] == "("
                and sig[idx - 2][0] == "IDENT"
                and sig[idx - 2][1].lower() == "nullif"
                and close_idx + 3 < len(sig)
                and sig[close_idx + 1][0] == "SYM"
                and sig[close_idx + 1][1] == ","
                and sig[close_idx + 2][0] == "STRING"
                and sig[close_idx + 2][1] == "''"
                and sig[close_idx + 3][0] == "SYM"
                and sig[close_idx + 3][1] == ")"
            ):
                continue

            # Skip DuckDB struct variant: regexp_extract(str, pat, ['a', 'b'])
            args = _extract_top_level_arg_spans(sig, idx + 1, close_idx)
            if len(args) >= 3 and args[2] and args[2][0][0] == "SYM" and args[2][0][1] == "[":
                continue

            inner_expr = current[start:end_pos]
            replacement = (start, end_pos, f"NULLIF({inner_expr}, '')")
            break

        if replacement is None:
            break

        r_start, r_end, r_text = replacement
        current = current[:r_start] + r_text + current[r_end:]
        rewritten_count += 1

    return current, rewritten_count


def validate_and_normalize_sql(
    sql: str,
    *,
    allowed_tables: Sequence[str] | None = None,
) -> NormalizedSql:
    """Validate single-statement read-only SQL and enforce NULLIF regexp_extract semantics."""
    stripped = sql.strip()
    if not stripped:
        raise SqlValidationError("SQL query must not be empty")

    tokens = _scan_sql_tokens(stripped)
    sig = [t for t in tokens if t[0] not in {"WS", "COMMENT"}]
    if not sig:
        raise SqlValidationError("SQL query contains no executable tokens")

    # Strip at most one trailing semicolon; reject stacked statements.
    if sig[-1][0] == "SYM" and sig[-1][1] == ";":
        cut_pos = sig[-1][2]
        stripped = stripped[:cut_pos].rstrip()
        sig = sig[:-1]
        if not sig:
            raise SqlValidationError("SQL query must not be empty")

    for kind, text, _, _ in sig:
        if kind == "SYM" and text == ";":
            raise SqlValidationError("Multiple SQL statements are forbidden")

    first_kind, first_text, _, _ = sig[0]
    if first_kind != "IDENT" or first_text.lower() not in {"select", "with"}:
        raise SqlValidationError("Only single-statement SELECT / WITH queries are permitted")

    allowed_lower = {t.lower() for t in allowed_tables} if allowed_tables is not None else None

    for idx, (kind, text, _, _) in enumerate(sig):
        lowered = text.lower()
        if kind == "IDENT":
            if lowered in _FORBIDDEN_SQL_KEYWORDS:
                raise SqlValidationError(f"Forbidden SQL keyword: {text!r}")
            is_call = idx + 1 < len(sig) and sig[idx + 1][0] == "SYM" and sig[idx + 1][1] == "("
            if is_call and (
                lowered in _FORBIDDEN_SQL_FUNCTIONS
                or lowered.startswith(("duckdb_", "pragma_"))
            ):
                raise SqlValidationError(f"Forbidden external/system function: {text!r}")

        # Check table references immediately after FROM / JOIN (including schema.table and file literals).
        if idx > 0 and sig[idx - 1][0] == "IDENT" and sig[idx - 1][1].lower() in {"from", "join"}:
            if kind == "STRING":
                raise SqlValidationError(
                    "File path / string literal replacement scans are forbidden"
                )
            if kind in {"IDENT", "QIDENT"}:
                ref_tok = (kind, text)
                # Resolve qualified schema.table -> inspect final table identifier.
                probe = idx
                while (
                    probe + 2 < len(sig)
                    and sig[probe + 1][0] == "SYM"
                    and sig[probe + 1][1] == "."
                    and sig[probe + 2][0] in {"IDENT", "QIDENT"}
                ):
                    probe += 2
                    ref_tok = (sig[probe][0], sig[probe][1])
                ref_kind, ref_text = ref_tok
                ref_name = (
                    ref_text[1:-1].replace('""', '"') if ref_kind == "QIDENT" else ref_text
                )
                ref_lower = ref_name.lower()
                if ref_lower.startswith(("staging_", "_safe_")):
                    raise SqlValidationError(
                        f"Direct access to internal staging table {ref_name!r} is forbidden"
                    )
                if allowed_lower is not None and ref_lower.startswith("raw_"):
                    if ref_lower not in allowed_lower:
                        raise SqlValidationError(
                            f"Unknown raw sheet table {ref_name!r}"
                        )

    normalized, rewritten = _rewrite_regexp_extract_nullif(stripped)
    return NormalizedSql(sql=normalized, rewritten_regexp_extract_count=rewritten)


# ---------------------------------------------------------------------------
# DuckDB Runner (Ingest + Dummy Inspection + Phase 1 Execution + Staging)
# ---------------------------------------------------------------------------


def _ensure_dir_secure(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def _connect_offline_duckdb(
    db_path: str | Path,
    *,
    read_only: bool,
    memory_limit: str = "512MB",
    threads: int = 2,
    lock_config: bool = True,
) -> duckdb.DuckDBPyConnection:
    config: dict[str, str] = {
        "enable_external_access": "false",
        "memory_limit": memory_limit,
        "threads": str(max(1, threads)),
    }
    if lock_config:
        config["lock_configuration"] = "true"
    return duckdb.connect(str(db_path), read_only=read_only, config=config)


_RE_SINGLE_QUOTED_LITERAL = re.compile(r"'(?:''|[^'])*'")
_RE_LONG_DIGIT_OR_HEX_LITERAL = re.compile(r"\b(?:0[xX][0-9a-fA-F]{4,}|\d{6,})\b")


def _sanitize_duckdb_error(exc: Exception) -> str:
    """Redact single-quoted literals and long numeric/hex values from DuckDB errors."""
    msg = _RE_SINGLE_QUOTED_LITERAL.sub("'<redacted>'", str(exc))
    return _RE_LONG_DIGIT_OR_HEX_LITERAL.sub("<redacted>", msg)


def _execute_with_timeout(
    conn: duckdb.DuckDBPyConnection,
    sql: str,
    timeout_seconds: float,
    *,
    sanitize_errors: bool = True,
) -> duckdb.DuckDBPyConnection:
    timed_out = False

    def _interrupt() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            conn.interrupt()
        except Exception:
            pass

    timer = threading.Timer(timeout_seconds, _interrupt)
    timer.daemon = True
    timer.start()
    try:
        return conn.execute(sql)
    except duckdb.InterruptException as exc:
        if timed_out:
            raise PipelineExecutionError(
                f"Phase 1 DuckDB query exceeded timeout ({timeout_seconds:.1f}s)"
            ) from exc
        raise PipelineExecutionError("Phase 1 DuckDB query interrupted") from exc
    except duckdb.Error as exc:
        detail = _sanitize_duckdb_error(exc) if sanitize_errors else str(exc)
        raise PipelineExecutionError(f"Phase 1 DuckDB execution error: {detail}") from exc
    finally:
        timer.cancel()


def _duckdb_type_from_description(desc_type: Any) -> str:
    text = str(desc_type).upper()
    if "BOOL" in text:
        return "BOOLEAN"
    if "INT" in text or "NUMBER" in text:
        return "BIGINT"
    if "FLOAT" in text or "DOUBLE" in text or "DEC" in text or "NUM" in text:
        return "DOUBLE"
    if "TIMESTAMP" in text or "DATETIME" in text:
        return "TIMESTAMP"
    if "DATE" in text:
        return "DATE"
    return "VARCHAR"


class DuckDBRunner:
    """Manages per-dataset Vault DuckDB files, Dummy Twin synthesis, and Phase 1 execution."""

    def __init__(
        self,
        vault_root: Path | str,
        *,
        limits: IngestLimits | None = None,
        memory_limit: str = "512MB",
        threads: int = 2,
        query_timeout_seconds: float = 30.0,
    ) -> None:
        self.vault_root = Path(vault_root)
        self.staging_dir = self.vault_root / "staging"
        self.limits = limits or IngestLimits()
        self.memory_limit = memory_limit
        self.threads = threads
        self.query_timeout_seconds = query_timeout_seconds
        _ensure_dir_secure(self.vault_root)
        _ensure_dir_secure(self.staging_dir)

    def dataset_db_path(self, dataset_id: str) -> Path:
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        return self.staging_dir / f"{dataset_id}.duckdb"

    def ingest_xlsx(
        self,
        xlsx_path: Path | str,
        *,
        dataset_id: str | None = None,
        original_filename: str | None = None,
        mode: DatasetMode = "L1",
        limits: IngestLimits | None = None,
    ) -> DatasetIngestResult:
        """Ingest a bounded `.xlsx` workbook into `vault/staging/<dataset_id>.duckdb`."""
        cfg = limits or self.limits
        src_path = Path(xlsx_path)
        validate_xlsx_file(src_path, original_filename=original_filename, limits=cfg)

        ds_id = (
            validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
            if dataset_id is not None
            else generate_dataset_id()
        )
        db_path = self.dataset_db_path(ds_id)
        if db_path.exists():
            db_path.unlink()

        wb_val: openpyxl.Workbook | None = None
        wb_form: openpyxl.Workbook | None = None
        try:
            try:
                wb_val = openpyxl.load_workbook(src_path, data_only=True, read_only=False)
                wb_form = openpyxl.load_workbook(src_path, data_only=False, read_only=False)
            except Exception as exc:
                raise UnsupportedFormatError(f"Failed to parse .xlsx workbook: {exc}") from exc

            if len(wb_val.sheetnames) == 0:
                raise UnsupportedFormatError("Workbook contains no worksheets")
            if len(wb_val.sheetnames) > cfg.max_sheets:
                raise IngestLimitError(
                    f"Worksheet count {len(wb_val.sheetnames)} exceeds limit {cfg.max_sheets}"
                )

            used_table_names: set[str] = set()
            sheet_metas: list[SheetMetadata] = []
            all_warnings: list[IngestWarning] = []
            total_rows = 0
            total_cells = 0

            conn = _connect_offline_duckdb(
                db_path,
                read_only=False,
                memory_limit=self.memory_limit,
                threads=self.threads,
                lock_config=True,
            )
            try:
                conn.execute("BEGIN TRANSACTION")
                for sheet_idx, sheet_name in enumerate(wb_val.sheetnames, start=1):
                    ws_val = wb_val[sheet_name]
                    ws_form = wb_form[sheet_name]
                    sheet_state = str(getattr(ws_val, "sheet_state", "visible") or "visible")
                    is_hidden = sheet_state != "visible"
                    table_name = sanitize_sheet_table_name(sheet_name, used_table_names, sheet_idx)

                    raw_max_row = int(ws_val.max_row or 0)
                    raw_max_col = int(ws_val.max_column or 0)
                    if raw_max_row > cfg.max_rows_per_sheet + 1:
                        raise IngestLimitError(
                            f"Sheet {sheet_name!r} row count {raw_max_row} exceeds limit {cfg.max_rows_per_sheet}"
                        )
                    if raw_max_col > cfg.max_columns_per_sheet:
                        raise IngestLimitError(
                            f"Sheet {sheet_name!r} column count {raw_max_col} exceeds limit {cfg.max_columns_per_sheet}"
                        )

                    # Build merged-cell anchor map so every cell in a merge receives its anchor value.
                    merged_ranges = list(ws_val.merged_cells.ranges)
                    merged_anchor: dict[tuple[int, int], tuple[int, int]] = {}
                    for rng in merged_ranges:
                        if rng.max_row > cfg.max_rows_per_sheet + 1:
                            raise IngestLimitError(
                                f"Merged range in sheet {sheet_name!r} exceeds row limit"
                            )
                        if rng.max_col > cfg.max_columns_per_sheet:
                            raise IngestLimitError(
                                f"Merged range in sheet {sheet_name!r} exceeds column limit"
                            )
                        anchor = (rng.min_row, rng.min_col)
                        for r in range(rng.min_row, rng.max_row + 1):
                            for c in range(rng.min_col, rng.max_col + 1):
                                merged_anchor[(r, c)] = anchor

                    grid: list[list[Any]] = []
                    formula_missing_cols: set[int] = set()
                    missing_formula_cache_count = 0

                    for r in range(1, raw_max_row + 1):
                        row_vals: list[Any] = []
                        for c in range(1, raw_max_col + 1):
                            total_cells += 1
                            if total_cells > cfg.max_total_cells:
                                raise IngestLimitError(
                                    f"Total cell count exceeds limit {cfg.max_total_cells}"
                                )

                            src_r, src_c = merged_anchor.get((r, c), (r, c))
                            cached_val = ws_val.cell(src_r, src_c).value
                            form_val = ws_form.cell(src_r, src_c).value

                            if (
                                (r, c) == (src_r, src_c)
                                and _is_formula_cell_value(form_val)
                                and cached_val is None
                            ):
                                missing_formula_cache_count += 1
                                formula_missing_cols.add(c)

                            if cached_val is not None:
                                text_len = len(str(cached_val))
                                if text_len > cfg.max_cell_length:
                                    raise IngestLimitError(
                                        f"Cell length {text_len} exceeds limit {cfg.max_cell_length}"
                                    )
                            row_vals.append(cached_val)
                        grid.append(row_vals)

                    # Trim trailing completely empty rows and columns
                    while grid and all(v is None or (isinstance(v, str) and v == "") for v in grid[-1]):
                        grid.pop()

                    eff_cols = raw_max_col
                    while eff_cols > 0 and all(
                        (row[eff_cols - 1] is None or (isinstance(row[eff_cols - 1], str) and row[eff_cols - 1] == ""))
                        for row in grid
                    ):
                        eff_cols -= 1

                    if not grid or eff_cols == 0:
                        headers = [("col_1", "col_1")]
                        data_rows: list[list[Any]] = []
                    else:
                        trimmed_grid = [row[:eff_cols] for row in grid]
                        headers = _deduplicate_headers(trimmed_grid[0])
                        data_rows = trimmed_grid[1:]

                    if len(data_rows) > cfg.max_rows_per_sheet:
                        raise IngestLimitError(
                            f"Sheet {sheet_name!r} data rows {len(data_rows)} exceeds limit {cfg.max_rows_per_sheet}"
                        )

                    col_profiles: list[ColumnProfile] = []
                    col_types: list[str] = []
                    for col_idx, (col_name, orig_header) in enumerate(headers):
                        col_values = [row[col_idx] for row in data_rows]
                        dtype = _infer_duckdb_column_type(col_values)
                        col_types.append(dtype)
                        col_profiles.append(
                            _infer_column_profile(col_name, orig_header, dtype, col_values)
                        )

                    col_defs = ['"row_id" BIGINT'] + [
                        f"{quote_ident(col_name)} {dtype}"
                        for (col_name, _), dtype in zip(headers, col_types)
                    ]
                    conn.execute(
                        f"CREATE TABLE {quote_ident(table_name)} ({', '.join(col_defs)})"
                    )

                    if data_rows:
                        placeholders = ", ".join(["?"] * (len(headers) + 1))
                        insert_sql = (
                            f"INSERT INTO {quote_ident(table_name)} VALUES ({placeholders})"
                        )
                        prepared_rows = [
                            tuple(
                                [row_num]
                                + [
                                    _coerce_value_for_duckdb(row[c_idx], col_types[c_idx])
                                    for c_idx in range(len(headers))
                                ]
                            )
                            for row_num, row in enumerate(data_rows, start=1)
                        ]
                        conn.executemany(insert_sql, prepared_rows)

                    sheet_warnings: list[IngestWarning] = []
                    if missing_formula_cache_count > 0:
                        affected_cols = tuple(
                            headers[c - 1][0]
                            for c in sorted(formula_missing_cols)
                            if 1 <= c <= len(headers)
                        )
                        sheet_warnings.append(
                            IngestWarning(
                                code="FORMULA_CACHE_MISSING",
                                sheet=sheet_name,
                                count=missing_formula_cache_count,
                                columns=affected_cols,
                                message=(
                                    f"Sheet {sheet_name!r} has {missing_formula_cache_count} formula "
                                    "cell(s) without cached values (loaded as NULL); re-save in Excel/LibreOffice "
                                    "to populate formula caches."
                                ),
                            )
                        )
                    if is_hidden:
                        sheet_warnings.append(
                            IngestWarning(
                                code="HIDDEN_SHEET_LOADED",
                                sheet=sheet_name,
                                count=len(data_rows),
                                message=f"Hidden worksheet {sheet_name!r} ({sheet_state}) was loaded as {table_name}.",
                            )
                        )

                    all_warnings.extend(sheet_warnings)
                    total_rows += len(data_rows)
                    sheet_metas.append(
                        SheetMetadata(
                            original_sheet_name=sheet_name,
                            table_name=table_name,
                            row_count=len(data_rows),
                            column_count=len(headers),
                            sheet_state=sheet_state,
                            is_hidden=is_hidden,
                            merged_cell_ranges=len(merged_ranges),
                            missing_formula_cache_count=missing_formula_cache_count,
                            columns=tuple(col_profiles),
                            warnings=tuple(sheet_warnings),
                        )
                    )

                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                conn.close()
                if db_path.exists():
                    try:
                        db_path.unlink()
                    except OSError:
                        pass
                raise
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

            return DatasetIngestResult(
                dataset_id=ds_id,
                mode=mode,
                sheets=tuple(sheet_metas),
                total_rows=total_rows,
                total_cells=total_cells,
                warnings=tuple(all_warnings),
                duckdb_path=db_path,
            )
        finally:
            if wb_val is not None:
                wb_val.close()
            if wb_form is not None:
                wb_form.close()

    def inspect_dummy(
        self,
        dataset: DatasetIngestResult,
        *,
        sheet: str | None = None,
        mode: DatasetMode | None = None,
        l2_authorized: bool = False,
        include_masked_text_samples: int = 0,
        remark_masker: Callable[[str], str] | None = None,
        num_dummy_rows: int = 8,
    ) -> DummyInspectionResult:
        """Build `xlsx_inspect_dummy` output with 5-10 pure-synthetic Dummy Twin rows.

        Under L1 (or unauthorized L2), strictly returns 0 real-remark samples.
        Under explicitly authorized L2, returns <= 5 five-layer-masked remark
        samples and fails closed if the masker is missing or raises.
        """
        effective_mode: DatasetMode = mode or dataset.mode
        if sheet is not None:
            selected_sheets = tuple(
                s
                for s in dataset.sheets
                if s.original_sheet_name == sheet or s.table_name == sheet
            )
            if not selected_sheets:
                raise EngineError(f"Worksheet {sheet!r} not found in dataset", code="SHEET_NOT_FOUND")
        else:
            selected_sheets = dataset.sheets

        dummy_rows: dict[str, list[dict[str, Any]]] = {
            s.table_name: synthesize_dummy_twin(
                s,
                dataset_id=dataset.dataset_id,
                num_rows=num_dummy_rows,
            )
            for s in selected_sheets
        }

        masked_samples: list[dict[str, Any]] = []
        requested = max(0, int(include_masked_text_samples))
        if effective_mode == "L2" and l2_authorized and requested > 0:
            if remark_masker is None:
                raise L2FailClosedError(
                    "L2 masked remark samples require an active 5-layer masker (Fail-Closed)"
                )
            sample_cap = min(requested, 5)
            raw_candidates = self._collect_remark_candidates(
                dataset.dataset_id,
                selected_sheets,
                limit=sample_cap,
            )
            for table_name, col_name, raw_text in raw_candidates:
                try:
                    masked_text = remark_masker(raw_text)
                except Exception as exc:
                    raise L2FailClosedError(
                        f"5-layer remark masker failed (Fail-Closed): {exc}"
                    ) from exc
                if not isinstance(masked_text, str):
                    raise L2FailClosedError("5-layer remark masker returned non-string output")
                masked_samples.append(
                    {
                        "table": table_name,
                        "column": col_name,
                        "maskedText": masked_text,
                    }
                )

        return DummyInspectionResult(
            dataset_id=dataset.dataset_id,
            mode=effective_mode,
            sheets=selected_sheets,
            dummy_rows=dummy_rows,
            masked_remark_samples=tuple(masked_samples),
        )

    def _collect_remark_candidates(
        self,
        dataset_id: str,
        sheets: Sequence[SheetMetadata],
        *,
        limit: int,
    ) -> list[tuple[str, str, str]]:
        db_path = self.dataset_db_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset DuckDB not found for {dataset_id}")

        results: list[tuple[str, str, str]] = []
        seen_texts: set[str] = set()
        conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            for sheet_meta in sheets:
                remark_cols = [
                    c.name for c in sheet_meta.columns if c.sensitivity == SensitivityKind.REMARK
                ]
                for col_name in remark_cols:
                    if len(results) >= limit:
                        return results
                    sql = (
                        f"SELECT DISTINCT CAST({quote_ident(col_name)} AS VARCHAR) AS txt "
                        f"FROM {quote_ident(sheet_meta.table_name)} "
                        f"WHERE NULLIF(TRIM(CAST({quote_ident(col_name)} AS VARCHAR)), '') IS NOT NULL "
                        f"LIMIT {limit * 3}"
                    )
                    for (txt,) in conn.execute(sql).fetchall():
                        if txt is None:
                            continue
                        cleaned = str(txt).strip()
                        if cleaned and cleaned not in seen_texts:
                            seen_texts.add(cleaned)
                            results.append((sheet_meta.table_name, col_name, cleaned))
                            if len(results) >= limit:
                                return results
        finally:
            conn.close()
        return results

    def _list_raw_tables(self, conn: duckdb.DuckDBPyConnection) -> list[str]:
        rows = conn.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = 'main' AND table_name LIKE 'raw_%'"
        ).fetchall()
        return [str(r[0]) for r in rows]

    def run_phase1_pipeline(
        self,
        dataset_id: str,
        duckdb_sql: str,
        *,
        exec_mode: ExecMode = "stage_real",
        dataset_mode: DatasetMode = "L1",
        l2_extract_spec: L2ExtractSpec | None = None,
        target_constraints: Sequence[ColumnConstraint] = (),
        existing_primary_keys: set[tuple[Any, ...]] | None = None,
        write_mode: WriteMode = "insert",
        sdc_k: int = DEFAULT_SDC_K,
        dataset_meta: DatasetIngestResult | None = None,
        max_output_rows: int = 200_000,
        run_id: str | None = None,
        staging_id: str | None = None,
    ) -> PipelineResult:
        """Execute Phase 1 pure network-less DuckDB SQL and materialize Staging tables.

        - `enable_external_access=false`, `lock_configuration=true`, zero Python UDFs.
        - Agent SQL runs strictly on a `read_only=True` connection against `raw_<sheet>`.
        - Enforces `NULLIF(regexp_extract(...), '')` semantics.
        - Materializes unmatched `row_id`s into persistent `staging_unmatched_<run_id>`
          (NEVER `TEMP TABLE`) inside `vault/staging/<dataset_id>.duckdb`, then commits
          and closes the Phase 1 connection cleanly.
        - Produces frozen `staging_<staging_id>` with immutable SHA-256 `staging_hash`
          and deterministic `commit_id = sha256(staging_id + ":" + staging_hash)`.
        """
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        if dataset_mode not in ("L1", "L2"):
            raise EngineError(f"Unsupported dataset mode: {dataset_mode!r}", code="INVALID_MODE")
        if exec_mode not in ("test_dummy", "stage_real"):
            raise EngineError(f"Unsupported exec_mode: {exec_mode!r}", code="INVALID_MODE")
        if write_mode not in ("insert", "upsert"):
            raise EngineError(f"Unsupported write_mode: {write_mode!r}", code="INVALID_MODE")
        if sdc_k < MIN_SDC_K:
            raise ValueError(f"SDC threshold k must be >= {MIN_SDC_K}, got {sdc_k}")

        if dataset_mode == "L1" and l2_extract_spec is not None:
            raise L1PolicyViolationError(
                "L1 datasets strictly forbid l2_extract_spec; switch dataset to L2 explicitly"
            )

        if exec_mode == "test_dummy":
            if dataset_meta is None:
                raise PipelineExecutionError(
                    "exec_mode='test_dummy' requires dataset_meta to synthesize Dummy Twin tables"
                )
            return self._run_test_dummy(
                dataset_meta=dataset_meta,
                duckdb_sql=duckdb_sql,
                l2_extract_spec=l2_extract_spec,
                target_constraints=target_constraints,
                existing_primary_keys=existing_primary_keys,
                write_mode=write_mode,
                sdc_k=sdc_k,
                max_output_rows=max_output_rows,
            )

        return self._run_stage_real(
            dataset_id=dataset_id,
            duckdb_sql=duckdb_sql,
            l2_extract_spec=l2_extract_spec,
            target_constraints=target_constraints,
            existing_primary_keys=existing_primary_keys,
            write_mode=write_mode,
            sdc_k=sdc_k,
            max_output_rows=max_output_rows,
            run_id=run_id,
            staging_id=staging_id,
        )

    def run_readonly_query(
        self,
        *,
        dataset_id: str,
        duckdb_sql: str,
        max_rows: int = 500,
        duckdb_path: Path | None = None,
    ) -> ReadOnlyQueryResult:
        """Execute a validated read-only SQL query against a dataset's raw_* tables."""
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        db_path = duckdb_path if duckdb_path is not None else self._dataset_duckdb_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset Vault DuckDB does not exist: {dataset_id}")

        capped = max(1, int(max_rows))
        t0 = time.perf_counter()
        ro_conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            raw_tables = self._list_raw_tables(ro_conn)
            normalized = validate_and_normalize_sql(duckdb_sql, allowed_tables=raw_tables)
            cursor = _execute_with_timeout(ro_conn, normalized.sql, self.query_timeout_seconds)
            description = cursor.description or []
            out_columns = tuple(str(col[0]) for col in description)
            fetched = cursor.fetchmany(capped + 1)
            truncated = len(fetched) > capped
            out_rows = tuple(tuple(r) for r in fetched[:capped])
        finally:
            ro_conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)
        return ReadOnlyQueryResult(
            columns=out_columns,
            rows=out_rows,
            truncated=truncated,
            duration_ms=duration_ms,
            normalized_sql=normalized.sql,
            raw_tables=tuple(raw_tables),
        )

    def export_query_to_xlsx(
        self,
        *,
        dataset_id: str,
        duckdb_sql: str,
        export_path: Path,
        sheet_name: str = "Export",
        duckdb_path: Path | None = None,
        max_rows: int | None = None,
        batch_size: int = 2000,
    ) -> XlsxExportQueryResult:
        """Stream a validated read-only DuckDB query over raw_* tables directly to `.xlsx`."""
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        db_path = duckdb_path if duckdb_path is not None else self._dataset_duckdb_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset Vault DuckDB does not exist: {dataset_id}")

        from openpyxl.cell import WriteOnlyCell

        row_cap = max(1, int(max_rows if max_rows is not None else self.limits.max_rows_per_sheet))
        clean_sheet_name = re.sub(r"[\[\]:*?/\\]", "_", (sheet_name or "Export").strip())[:31] or "Export"
        export_path.parent.mkdir(parents=True, exist_ok=True)

        def _serialize_export_value(value: Any) -> Any:
            if value is None or isinstance(value, (bool, int, float, str)):
                return value
            if isinstance(value, _decimal.Decimal):
                return float(value) if value % 1 else int(value)
            if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
                return value.isoformat()
            if isinstance(value, (bytes, bytearray, memoryview)):
                return bytes(value).hex()
            return str(value)

        t0 = time.perf_counter()
        ro_conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        row_count = 0
        out_columns: tuple[str, ...] = ()
        wb: openpyxl.Workbook | None = None
        try:
            raw_tables = self._list_raw_tables(ro_conn)
            normalized = validate_and_normalize_sql(duckdb_sql, allowed_tables=raw_tables)
            cursor = _execute_with_timeout(ro_conn, normalized.sql, self.query_timeout_seconds)
            description = cursor.description or []
            out_columns = tuple(str(col[0]) for col in description)

            wb = openpyxl.Workbook(write_only=True)
            ws = wb.create_sheet(title=clean_sheet_name)

            def _safe_excel_cell(value: Any) -> Any:
                serialized = _serialize_export_value(value)
                if isinstance(serialized, str):
                    cell = WriteOnlyCell(ws, value=serialized)
                    cell.data_type = "s"
                    return cell
                return serialized

            ws.append([_safe_excel_cell(col) for col in out_columns])
            fetch_size = max(1, int(batch_size))
            while True:
                batch = cursor.fetchmany(fetch_size)
                if not batch:
                    break
                for row in batch:
                    row_count += 1
                    if row_count > row_cap:
                        raise IngestLimitError(
                            f"Export row count exceeds limit {row_cap}"
                        )
                    ws.append([_safe_excel_cell(v) for v in row])

            wb.save(export_path)
            wb.close()
            wb = None
        except Exception:
            if wb is not None:
                try:
                    wb.close()
                except Exception:
                    pass
            if export_path.exists():
                try:
                    export_path.unlink()
                except OSError:
                    pass
            raise
        finally:
            ro_conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)
        return XlsxExportQueryResult(
            columns=out_columns,
            row_count=row_count,
            sheet_name=clean_sheet_name,
            duration_ms=duration_ms,
            normalized_sql=normalized.sql,
            raw_tables=tuple(raw_tables),
        )

    def _run_test_dummy(
        self,
        *,
        dataset_meta: DatasetIngestResult,
        duckdb_sql: str,
        l2_extract_spec: L2ExtractSpec | None,
        target_constraints: Sequence[ColumnConstraint],
        existing_primary_keys: set[tuple[Any, ...]] | None,
        write_mode: WriteMode,
        sdc_k: int,
        max_output_rows: int,
    ) -> PipelineResult:
        allowed_tables = [s.table_name for s in dataset_meta.sheets]
        normalized = validate_and_normalize_sql(duckdb_sql, allowed_tables=allowed_tables)

        # In-memory offline DuckDB loaded solely with pure-synthetic Dummy Twin rows.
        conn = _connect_offline_duckdb(
            ":memory:",
            read_only=False,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            for sheet_meta in dataset_meta.sheets:
                dummy = synthesize_dummy_twin(
                    sheet_meta,
                    dataset_id=dataset_meta.dataset_id,
                    num_rows=8,
                )
                col_defs = ['"row_id" BIGINT'] + [
                    f"{quote_ident(col.name)} {col.duckdb_type}"
                    for col in sheet_meta.columns
                ]
                conn.execute(
                    f"CREATE TABLE {quote_ident(sheet_meta.table_name)} ({', '.join(col_defs)})"
                )
                placeholders = ", ".join(["?"] * (len(sheet_meta.columns) + 1))
                insert_sql = (
                    f"INSERT INTO {quote_ident(sheet_meta.table_name)} VALUES ({placeholders})"
                )
                rows_to_insert = [
                    tuple(
                        [row["row_id"]]
                        + [
                            _coerce_value_for_duckdb(row[col.name], col.duckdb_type)
                            for col in sheet_meta.columns
                        ]
                    )
                    for row in dummy
                ]
                conn.executemany(insert_sql, rows_to_insert)

            cursor = _execute_with_timeout(conn, normalized.sql, self.query_timeout_seconds)
            description = cursor.description or []
            out_columns = tuple(str(col[0]) for col in description)
            out_rows = cursor.fetchmany(max_output_rows + 1)
            if len(out_rows) > max_output_rows:
                raise IngestLimitError(f"Output row count exceeds limit {max_output_rows}")
        finally:
            conn.close()

        sdc_report = validate_rows_against_schema(
            out_columns,
            out_rows,
            target_constraints,
            k=sdc_k,
            existing_primary_keys=existing_primary_keys,
            write_mode=write_mode,
        )
        insert_count, update_count = _compute_write_counts(
            out_columns,
            out_rows,
            target_constraints,
            existing_primary_keys,
            write_mode,
        )
        unmatched_count, regex_hit_rate = _compute_unmatched_metrics(
            out_columns,
            out_rows,
            l2_extract_spec=l2_extract_spec,
            source_lookup=None,
        )

        return PipelineResult(
            exec_mode="test_dummy",
            dataset_id=dataset_meta.dataset_id,
            staging_id=None,
            staging_hash=None,
            commit_id=None,
            stats=PipelineStats(
                total_rows=len(out_rows),
                insert_count=insert_count,
                update_count=update_count,
                regex_hit_rate=regex_hit_rate,
                qllm_calls=0,
            ),
            sdc_report=sdc_report,
            output_columns=out_columns,
            staging_table=None,
            unmatched_table=None,
            unmatched_count=unmatched_count,
            rewritten_regexp_extract_count=normalized.rewritten_regexp_extract_count,
        )

    def _run_stage_real(
        self,
        *,
        dataset_id: str,
        duckdb_sql: str,
        l2_extract_spec: L2ExtractSpec | None,
        target_constraints: Sequence[ColumnConstraint],
        existing_primary_keys: set[tuple[Any, ...]] | None,
        write_mode: WriteMode,
        sdc_k: int,
        max_output_rows: int,
        run_id: str | None,
        staging_id: str | None,
    ) -> PipelineResult:
        db_path = self.dataset_db_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset Vault DuckDB does not exist: {dataset_id}")

        r_id = (
            validate_opaque_id(run_id, _RE_OPAQUE_RUN_ID, "run_id")
            if run_id is not None
            else generate_run_id()
        )
        stg_id = (
            validate_opaque_id(staging_id, _RE_OPAQUE_STAGING_ID, "staging_id")
            if staging_id is not None
            else generate_staging_id()
        )

        # Phase 1A: Execute untrusted agent SQL on a strictly read-only, offline connection.
        ro_conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        source_lookup: dict[Any, str] | None = None
        try:
            raw_tables = self._list_raw_tables(ro_conn)
            normalized = validate_and_normalize_sql(duckdb_sql, allowed_tables=raw_tables)

            if l2_extract_spec is not None:
                if l2_extract_spec.source_table not in raw_tables:
                    raise PipelineExecutionError(
                        f"l2_extract_spec source_table {l2_extract_spec.source_table!r} not found in raw_* tables"
                    )

            cursor = _execute_with_timeout(ro_conn, normalized.sql, self.query_timeout_seconds)
            description = cursor.description or []
            out_columns = tuple(str(col[0]) for col in description)
            out_types = tuple(_duckdb_type_from_description(col[1]) for col in description)

            out_rows: list[tuple[Any, ...]] = []
            while True:
                batch = cursor.fetchmany(10_000)
                if not batch:
                    break
                out_rows.extend(batch)
                if len(out_rows) > max_output_rows:
                    raise IngestLimitError(f"Output row count exceeds limit {max_output_rows}")

            if l2_extract_spec is not None:
                if l2_extract_spec.row_id_column not in out_columns:
                    raise PipelineExecutionError(
                        f"l2_extract_spec requires {l2_extract_spec.row_id_column!r} in SQL SELECT output"
                    )
                missing_targets = [
                    t for t in l2_extract_spec.target_columns if t not in out_columns
                ]
                if missing_targets:
                    raise PipelineExecutionError(
                        f"l2_extract_spec target_columns missing from SQL output: {missing_targets}"
                    )
                src_sql = (
                    f"SELECT {quote_ident(l2_extract_spec.row_id_column)}, "
                    f"CAST({quote_ident(l2_extract_spec.source_column)} AS VARCHAR) "
                    f"FROM {quote_ident(l2_extract_spec.source_table)}"
                )
                source_lookup = {
                    rid: ("" if val is None else str(val))
                    for rid, val in ro_conn.execute(src_sql).fetchall()
                }
        finally:
            ro_conn.close()

        # Deterministic row ordering (by row_id ASC when present) for immutable staging_hash.
        if "row_id" in out_columns:
            rid_idx = out_columns.index("row_id")
            out_rows.sort(key=lambda r: (r[rid_idx] is None, r[rid_idx]))

        unmatched_rows: list[tuple[Any, str, str]] = []
        regex_hit_rate = 1.0
        if l2_extract_spec is not None:
            rid_idx = out_columns.index(l2_extract_spec.row_id_column)
            src_col_in_out = (
                out_columns.index(l2_extract_spec.source_column)
                if l2_extract_spec.source_column in out_columns
                else None
            )
            target_indices = [out_columns.index(c) for c in l2_extract_spec.target_columns]

            eligible_count = 0
            matched_count = 0
            for row in out_rows:
                rid = row[rid_idx]
                if source_lookup is not None:
                    src_text = source_lookup.get(rid, "")
                elif src_col_in_out is not None and row[src_col_in_out] is not None:
                    src_text = str(row[src_col_in_out])
                else:
                    src_text = ""

                if not src_text.strip():
                    continue
                eligible_count += 1

                # Enforce NULLIF(..., '') unmatched check across all target fields.
                missing = [
                    l2_extract_spec.target_columns[pos]
                    for pos, col_i in enumerate(target_indices)
                    if row[col_i] is None
                    or (isinstance(row[col_i], str) and row[col_i].strip() == "")
                ]
                if missing:
                    unmatched_rows.append((rid, src_text, json.dumps(missing, ensure_ascii=False)))
                else:
                    matched_count += 1

            regex_hit_rate = (matched_count / eligible_count) if eligible_count > 0 else 1.0

        # Phase 1B: Materialize persistent Vault tables (NEVER TEMP TABLE), commit & close.
        staging_table = f"staging_{stg_id}"
        unmatched_table = f"staging_unmatched_{r_id}" if l2_extract_spec is not None else None

        rw_conn = _connect_offline_duckdb(
            db_path,
            read_only=False,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            rw_conn.execute("BEGIN TRANSACTION")

            if unmatched_table is not None and l2_extract_spec is not None:
                rw_conn.execute(f"DROP TABLE IF EXISTS {quote_ident(unmatched_table)}")
                rw_conn.execute(
                    f"CREATE TABLE {quote_ident(unmatched_table)} ("
                    f"{quote_ident(l2_extract_spec.row_id_column)} BIGINT, "
                    f"{quote_ident(l2_extract_spec.source_column)} VARCHAR, "
                    f'"missing_fields" VARCHAR)'
                )
                if unmatched_rows:
                    rw_conn.executemany(
                        f"INSERT INTO {quote_ident(unmatched_table)} VALUES (?, ?, ?)",
                        unmatched_rows,
                    )

            rw_conn.execute(f"DROP TABLE IF EXISTS {quote_ident(staging_table)}")
            if out_columns:
                # Refine column types from actual values so NULL-heavy expressions stay safe.
                inferred_types = [
                    _refine_output_type(out_types[i], [row[i] for row in out_rows])
                    for i in range(len(out_columns))
                ]
                col_defs = [
                    f"{quote_ident(c_name)} {c_type}"
                    for c_name, c_type in zip(out_columns, inferred_types)
                ]
                rw_conn.execute(
                    f"CREATE TABLE {quote_ident(staging_table)} ({', '.join(col_defs)})"
                )
                if out_rows:
                    placeholders = ", ".join(["?"] * len(out_columns))
                    coerced_rows = [
                        tuple(
                            _coerce_value_for_duckdb(row[i], inferred_types[i])
                            for i in range(len(out_columns))
                        )
                        for row in out_rows
                    ]
                    rw_conn.executemany(
                        f"INSERT INTO {quote_ident(staging_table)} VALUES ({placeholders})",
                        coerced_rows,
                    )
                    # Read back persisted DuckDB representation so staging_hash matches commit-time verification
                    # (e.g. DuckDB TIMESTAMP strips tzinfo on write).
                    rb_cur = rw_conn.execute(f"SELECT * FROM {quote_ident(staging_table)}")
                    out_columns = tuple(str(d[0]) for d in (rb_cur.description or []))
                    persisted_rows = list(rb_cur.fetchall())
                    if "row_id" in out_columns:
                        rid_idx = out_columns.index("row_id")
                        persisted_rows.sort(key=lambda r: (r[rid_idx] is None, r[rid_idx]))
                    out_rows = persisted_rows
            else:
                rw_conn.execute(f'CREATE TABLE {quote_ident(staging_table)} ("_empty" INTEGER)')

            rw_conn.execute("COMMIT")
        except Exception as exc:
            try:
                rw_conn.execute("ROLLBACK")
            except Exception:
                pass
            raise PipelineExecutionError(f"Failed to persist staging tables: {exc}") from exc
        finally:
            rw_conn.close()

        staging_hash = compute_staging_hash(out_columns, out_rows)
        commit_id = compute_commit_id(stg_id, staging_hash)

        sdc_report = validate_rows_against_schema(
            out_columns,
            out_rows,
            target_constraints,
            k=sdc_k,
            existing_primary_keys=existing_primary_keys,
            write_mode=write_mode,
        )
        insert_count, update_count = _compute_write_counts(
            out_columns,
            out_rows,
            target_constraints,
            existing_primary_keys,
            write_mode,
        )

        return PipelineResult(
            exec_mode="stage_real",
            dataset_id=dataset_id,
            staging_id=stg_id,
            staging_hash=staging_hash,
            commit_id=commit_id,
            stats=PipelineStats(
                total_rows=len(out_rows),
                insert_count=insert_count,
                update_count=update_count,
                regex_hit_rate=regex_hit_rate,
                qllm_calls=0,
            ),
            sdc_report=sdc_report,
            output_columns=out_columns,
            staging_table=staging_table,
            unmatched_table=unmatched_table,
            run_id=r_id,
            unmatched_count=len(unmatched_rows),
            rewritten_regexp_extract_count=normalized.rewritten_regexp_extract_count,
        )

    def revalidate_staging(
        self,
        dataset_id: str,
        staging_id: str,
        *,
        target_constraints: Sequence[ColumnConstraint] = (),
        existing_primary_keys: set[tuple[Any, ...]] | None = None,
        write_mode: WriteMode = "insert",
        sdc_k: int = DEFAULT_SDC_K,
    ) -> tuple[FrozenStagingSnapshot, SdcReport, int, int]:
        """Recompute hash, SDC clusters, and write counts after Stage 2 merges L2 results."""
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        validate_opaque_id(staging_id, _RE_OPAQUE_STAGING_ID, "staging_id")
        db_path = self.dataset_db_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset Vault DuckDB not found: {dataset_id}")

        staging_table = f"staging_{staging_id}"
        conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            cur = conn.execute(f"SELECT * FROM {quote_ident(staging_table)}")
            columns = tuple(str(col[0]) for col in (cur.description or []))
            rows = cur.fetchall()
        except duckdb.Error as exc:
            raise PipelineExecutionError(f"Staging table {staging_table!r} not readable: {exc}") from exc
        finally:
            conn.close()

        if "row_id" in columns:
            rid_idx = columns.index("row_id")
            rows.sort(key=lambda r: (r[rid_idx] is None, r[rid_idx]))

        staging_hash = compute_staging_hash(columns, rows)
        commit_id = compute_commit_id(staging_id, staging_hash)
        sdc_report = validate_rows_against_schema(
            columns,
            rows,
            target_constraints,
            k=sdc_k,
            existing_primary_keys=existing_primary_keys,
            write_mode=write_mode,
        )
        insert_count, update_count = _compute_write_counts(
            columns,
            rows,
            target_constraints,
            existing_primary_keys,
            write_mode,
        )
        snapshot = FrozenStagingSnapshot(
            staging_id=staging_id,
            staging_table=staging_table,
            staging_hash=staging_hash,
            commit_id=commit_id,
            columns=columns,
            row_count=len(rows),
        )
        return snapshot, sdc_report, insert_count, update_count

    def freeze_staging_table(
        self,
        dataset_id: str,
        staging_id: str,
    ) -> FrozenStagingSnapshot:
        """Read a persisted `staging_<staging_id>` table and compute its immutable hash & commit_id."""
        validate_opaque_id(dataset_id, _RE_OPAQUE_DATASET_ID, "dataset_id")
        validate_opaque_id(staging_id, _RE_OPAQUE_STAGING_ID, "staging_id")
        db_path = self.dataset_db_path(dataset_id)
        if not db_path.is_file():
            raise PipelineExecutionError(f"Dataset Vault DuckDB not found: {dataset_id}")

        staging_table = f"staging_{staging_id}"
        conn = _connect_offline_duckdb(
            db_path,
            read_only=True,
            memory_limit=self.memory_limit,
            threads=self.threads,
            lock_config=True,
        )
        try:
            cur = conn.execute(f"SELECT * FROM {quote_ident(staging_table)}")
            columns = tuple(str(col[0]) for col in (cur.description or []))
            rows = cur.fetchall()
        except duckdb.Error as exc:
            raise PipelineExecutionError(f"Staging table {staging_table!r} not readable: {exc}") from exc
        finally:
            conn.close()

        if "row_id" in columns:
            rid_idx = columns.index("row_id")
            rows.sort(key=lambda r: (r[rid_idx] is None, r[rid_idx]))

        staging_hash = compute_staging_hash(columns, rows)
        commit_id = compute_commit_id(staging_id, staging_hash)
        return FrozenStagingSnapshot(
            staging_id=staging_id,
            staging_table=staging_table,
            staging_hash=staging_hash,
            commit_id=commit_id,
            columns=columns,
            row_count=len(rows),
        )

    def verify_staging_hash(
        self,
        dataset_id: str,
        staging_id: str,
        expected_hash: str,
    ) -> FrozenStagingSnapshot:
        """Verify that a frozen staging table matches `expected_hash` before commit."""
        snapshot = self.freeze_staging_table(dataset_id, staging_id)
        if not secrets.compare_digest(snapshot.staging_hash, expected_hash):
            raise PipelineExecutionError(
                f"Staging hash mismatch for {staging_id}: snapshot has changed"
            )
        return snapshot


def _refine_output_type(desc_type: str, values: Sequence[Any]) -> str:
    non_null = [v for v in values if v is not None]
    if not non_null:
        return desc_type
    return _infer_duckdb_column_type(non_null)


def _compute_write_counts(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    constraints: Sequence[ColumnConstraint],
    existing_primary_keys: set[tuple[Any, ...]] | None,
    write_mode: WriteMode,
) -> tuple[int, int]:
    total = len(rows)
    if write_mode != "upsert" or not existing_primary_keys:
        return total, 0
    pk_cols = [c.name for c in constraints if c.primary_key]
    if not pk_cols or any(col not in columns for col in pk_cols):
        return total, 0
    pk_indices = [columns.index(col) for col in pk_cols]
    updates = 0
    for row in rows:
        key = tuple(row[idx] for idx in pk_indices)
        if key in existing_primary_keys:
            updates += 1
    return total - updates, updates


def _compute_unmatched_metrics(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    l2_extract_spec: L2ExtractSpec | None,
    source_lookup: Mapping[Any, str] | None,
) -> tuple[int, float]:
    if l2_extract_spec is None:
        return 0, 1.0
    if any(c not in columns for c in l2_extract_spec.target_columns):
        return 0, 1.0
    target_indices = [columns.index(c) for c in l2_extract_spec.target_columns]
    src_idx = (
        columns.index(l2_extract_spec.source_column)
        if l2_extract_spec.source_column in columns
        else None
    )
    rid_idx = (
        columns.index(l2_extract_spec.row_id_column)
        if l2_extract_spec.row_id_column in columns
        else None
    )
    eligible = 0
    unmatched = 0
    for row in rows:
        src_text = ""
        if src_idx is not None and row[src_idx] is not None:
            src_text = str(row[src_idx])
        elif source_lookup is not None and rid_idx is not None:
            src_text = source_lookup.get(row[rid_idx], "")
        if src_idx is not None or source_lookup is not None:
            if not src_text.strip():
                continue
        eligible += 1
        if any(
            row[i] is None or (isinstance(row[i], str) and row[i].strip() == "")
            for i in target_indices
        ):
            unmatched += 1
    hit_rate = ((eligible - unmatched) / eligible) if eligible > 0 else 1.0
    return unmatched, hit_rate
