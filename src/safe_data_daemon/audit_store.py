"""Zero-plaintext persistent SQLite audit store and in-RAM PlaceholderVault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .config import utc_now_iso

logger = logging.getLogger(__name__)

AuditSource = Literal["mysql", "pg", "xlsx", "intercept"]
AuditStatus = Literal[
    "masked",
    "export_ready",
    "pending_review",
    "committed",
    "discarded",
    "intercepted",
    "failed",
    "browsed",
]
StepStatus = Literal["done", "pending", "blocked", "skipped"]

PLACEHOLDER_TOKEN_RE = re.compile(r"^\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{12}\}\}$")
_KIND_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")

_ALLOWED_LOCATION_KEYS: frozenset[str] = frozenset(
    {
        "sheet",
        "table",
        "row",
        "col",
        "column",
        "column_index",
        "output_row",
        "field",
        "start",
        "end",
    }
)

_FORBIDDEN_AUDIT_KEYS: frozenset[str] = frozenset(
    {
        "plaintext",
        "raw",
        "raw_value",
        "raw_text",
        "raw_row",
        "raw_rows",
        "raw_prefix",
        "prefix",
        "sensitive_prefix",
        "original",
        "original_value",
        "original_text",
        "canonical_plaintext",
        "secret",
        "password",
        "dsn",
        "read_dsn",
        "write_dsn",
    }
)


class AuditPolicyError(ValueError):
    """Raised when an audit payload violates zero-plaintext/zero-prefix constraints."""


def _validate_no_forbidden_keys(obj: Any, *, context: str) -> None:
    """Recursively reject keys that indicate raw sensitive values or prefixes."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            lowered = str(key).strip().lower()
            if lowered in _FORBIDDEN_AUDIT_KEYS:
                raise AuditPolicyError(
                    f"Forbidden sensitive key '{key}' in {context}; audit store must remain zero-plaintext/zero-prefix"
                )
            _validate_no_forbidden_keys(value, context=f"{context}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _validate_no_forbidden_keys(item, context=f"{context}[{idx}]")


def validate_placeholder_token(token: str) -> str:
    """Ensure a placeholder token strictly conforms to the 60-bit Base32 format."""
    if not PLACEHOLDER_TOKEN_RE.match(token):
        raise AuditPolicyError(
            f"Invalid 60-bit placeholder token '{token}'; expected '{{{{KIND_<12-base32>}}}}'"
        )
    return token


def _validate_location_dict(location: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in location.items():
        if key not in _ALLOWED_LOCATION_KEYS:
            raise AuditPolicyError(
                f"Disallowed location key '{key}'; allowed keys: {sorted(_ALLOWED_LOCATION_KEYS)}"
            )
        if not isinstance(value, (str, int, type(None))):
            raise AuditPolicyError(
                f"Location value for '{key}' must be str, int, or None"
            )
        sanitized[key] = value
    return sanitized


class FlowStep(BaseModel):
    """One step of the 5-step audit flow summary."""

    model_config = ConfigDict(extra="forbid")

    step: int = Field(..., ge=1, le=5)
    label: str = Field(..., min_length=1, max_length=80)
    detail: str = Field(default="", max_length=200)
    status: StepStatus = Field(default="done")


class AuditDetectionEntry(BaseModel):
    """Zero-plaintext record of a single 60-bit placeholder token detected in an operation."""

    model_config = ConfigDict(extra="forbid")

    token: str
    category: str = Field(..., min_length=1, max_length=40)
    detector: str = Field(..., min_length=1, max_length=64)
    locations: list[dict[str, Any]] = Field(default_factory=list)
    count: int = Field(default=1, ge=1)
    allowed: bool = Field(default=False)

    @field_validator("token")
    @classmethod
    def _check_token(cls, value: str) -> str:
        return validate_placeholder_token(value)

    @field_validator("category")
    @classmethod
    def _normalize_category(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not _KIND_RE.match(cleaned):
            raise ValueError(f"Invalid category '{value}'")
        return cleaned

    @field_validator("locations")
    @classmethod
    def _check_locations(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [_validate_location_dict(loc) for loc in value]


class AuditRecord(BaseModel):
    """Persistent zero-plaintext, zero-prefix audit record."""

    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(..., min_length=4, max_length=64)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    source: AuditSource
    dataset_id: str | None = None
    connection_id: str | None = None
    staging_id: str | None = None
    export_id: str | None = None
    browse_id: str | None = None
    target_name: str = Field(default="", max_length=256)
    agent: str = Field(default="panel", min_length=1, max_length=64)
    policy_version: str = Field(default="v1", min_length=1, max_length=64)
    tier: Literal["L1", "L2"] = Field(default="L1")
    status: AuditStatus
    summary: str = Field(default="", max_length=512)
    steps: list[FlowStep] = Field(default_factory=list)
    total_masked_count: int = Field(default=0, ge=0)
    category_counts: dict[str, int] = Field(default_factory=dict)
    detections: list[AuditDetectionEntry] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("steps")
    @classmethod
    def _check_max_steps(cls, value: list[FlowStep]) -> list[FlowStep]:
        if len(value) > 5:
            raise ValueError("Audit flow summary supports at most 5 steps")
        return value

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_no_forbidden_keys(value, context="metadata")
        return value

    def recompute_counts(self) -> None:
        """Recompute total_masked_count and category_counts from active (non-allowed) detections."""
        counts: dict[str, int] = {}
        total = 0
        for det in self.detections:
            if det.allowed:
                continue
            counts[det.category] = counts.get(det.category, 0) + det.count
            total += det.count
        self.category_counts = counts
        self.total_masked_count = total


class AuditStore:
    """Thread-safe SQLite persistent audit store with strict zero-plaintext storage."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()
        if os.name == "posix" and self.db_path.exists():
            os.chmod(self.db_path, 0o600)

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_records (
                    record_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    source TEXT NOT NULL CHECK (source IN ('mysql', 'pg', 'xlsx', 'intercept')),
                    dataset_id TEXT,
                    connection_id TEXT,
                    staging_id TEXT,
                    export_id TEXT,
                    browse_id TEXT,
                    target_name TEXT NOT NULL DEFAULT '',
                    agent TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    tier TEXT NOT NULL DEFAULT 'L1' CHECK (tier IN ('L1', 'L2')),
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    steps_json TEXT NOT NULL DEFAULT '[]',
                    total_masked_count INTEGER NOT NULL DEFAULT 0,
                    category_counts_json TEXT NOT NULL DEFAULT '{}',
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_audit_records_created
                    ON audit_records (created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_records_source
                    ON audit_records (source, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_records_dataset
                    ON audit_records (dataset_id);
                CREATE INDEX IF NOT EXISTS idx_audit_records_connection
                    ON audit_records (connection_id);

                CREATE TABLE IF NOT EXISTS audit_detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL REFERENCES audit_records(record_id) ON DELETE CASCADE,
                    token TEXT NOT NULL,
                    category TEXT NOT NULL,
                    detector TEXT NOT NULL,
                    locations_json TEXT NOT NULL DEFAULT '[]',
                    count INTEGER NOT NULL DEFAULT 1,
                    allowed INTEGER NOT NULL DEFAULT 0,
                    UNIQUE (record_id, token)
                );

                CREATE INDEX IF NOT EXISTS idx_audit_detections_record
                    ON audit_detections (record_id);
                CREATE INDEX IF NOT EXISTS idx_audit_detections_token
                    ON audit_detections (token);
                """
            )

    def create_record(self, record: AuditRecord) -> AuditRecord:
        """Persist a new zero-plaintext audit record and its 60-bit token detections."""
        validated = AuditRecord.model_validate(record.model_dump())
        if validated.detections and validated.total_masked_count == 0 and not validated.category_counts:
            validated.recompute_counts()

        steps_json = json.dumps(
            [s.model_dump(mode="json") for s in validated.steps], ensure_ascii=False
        )
        category_counts_json = json.dumps(validated.category_counts, ensure_ascii=False)
        metadata_json = json.dumps(validated.metadata, ensure_ascii=False)

        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    """
                    INSERT INTO audit_records (
                        record_id, created_at, updated_at, source,
                        dataset_id, connection_id, staging_id, export_id, browse_id,
                        target_name, agent, policy_version, tier, status, summary,
                        steps_json, total_masked_count, category_counts_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        validated.record_id,
                        validated.created_at,
                        validated.updated_at,
                        validated.source,
                        validated.dataset_id,
                        validated.connection_id,
                        validated.staging_id,
                        validated.export_id,
                        validated.browse_id,
                        validated.target_name,
                        validated.agent,
                        validated.policy_version,
                        validated.tier,
                        validated.status,
                        validated.summary,
                        steps_json,
                        validated.total_masked_count,
                        category_counts_json,
                        metadata_json,
                    ),
                )
                for det in validated.detections:
                    self._conn.execute(
                        """
                        INSERT INTO audit_detections (
                            record_id, token, category, detector, locations_json, count, allowed
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            validated.record_id,
                            det.token,
                            det.category,
                            det.detector,
                            json.dumps(det.locations, ensure_ascii=False),
                            det.count,
                            1 if det.allowed else 0,
                        ),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return validated

    def _hydrate_record(self, row: sqlite3.Row, *, include_detections: bool = True) -> AuditRecord:
        detections: list[AuditDetectionEntry] = []
        if include_detections:
            det_rows = self._conn.execute(
                """
                SELECT token, category, detector, locations_json, count, allowed
                FROM audit_detections
                WHERE record_id = ?
                ORDER BY id ASC
                """,
                (row["record_id"],),
            ).fetchall()
            detections = [
                AuditDetectionEntry(
                    token=det["token"],
                    category=det["category"],
                    detector=det["detector"],
                    locations=json.loads(det["locations_json"]),
                    count=det["count"],
                    allowed=bool(det["allowed"]),
                )
                for det in det_rows
            ]

        return AuditRecord(
            record_id=row["record_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            source=row["source"],
            dataset_id=row["dataset_id"],
            connection_id=row["connection_id"],
            staging_id=row["staging_id"],
            export_id=row["export_id"],
            browse_id=row["browse_id"],
            target_name=row["target_name"],
            agent=row["agent"],
            policy_version=row["policy_version"],
            tier=row["tier"],
            status=row["status"],
            summary=row["summary"],
            steps=[FlowStep.model_validate(s) for s in json.loads(row["steps_json"])],
            total_masked_count=row["total_masked_count"],
            category_counts=json.loads(row["category_counts_json"]),
            detections=detections,
            metadata=json.loads(row["metadata_json"]),
        )

    def get_record(self, record_id: str) -> AuditRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_records WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            if row is None:
                return None
            return self._hydrate_record(row, include_detections=True)

    def list_records(
        self,
        *,
        source: str = "all",
        query: str | None = None,
        dataset_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_detections: bool = False,
    ) -> list[AuditRecord]:
        """List audit records in reverse chronological order with source and keyword filters."""
        clauses: list[str] = []
        params: list[Any] = []

        normalized_source = source.strip().lower()
        if normalized_source == "db":
            clauses.append("source IN ('mysql', 'pg')")
        elif normalized_source == "xlsx":
            clauses.append("source IN ('xlsx', 'intercept')")
        elif normalized_source in {"mysql", "pg", "intercept"}:
            clauses.append("source = ?")
            params.append(normalized_source)
        elif normalized_source == "xlsx_only":
            clauses.append("source = 'xlsx'")
        elif normalized_source != "all":
            raise ValueError(f"Unsupported source filter '{source}'")

        if dataset_id:
            clauses.append("dataset_id = ?")
            params.append(dataset_id)

        if query and query.strip():
            like = f"%{query.strip().lower()}%"
            clauses.append(
                "("
                "LOWER(target_name) LIKE ? OR "
                "LOWER(agent) LIKE ? OR "
                "LOWER(summary) LIKE ? OR "
                "LOWER(COALESCE(dataset_id, '')) LIKE ? OR "
                "LOWER(COALESCE(connection_id, '')) LIKE ? OR "
                "LOWER(record_id) LIKE ?"
                ")"
            )
            params.extend([like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM audit_records {where_sql} "
            "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?"
        )
        params.extend([max(1, min(limit, 500)), max(0, offset)])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._hydrate_record(r, include_detections=include_detections) for r in rows]

    def get_adjacent_record_ids(
        self,
        record_id: str,
        *,
        source: str = "all",
    ) -> tuple[str | None, str | None]:
        """Return (previous_newer_id, next_older_id) for detail-view prev/next navigation."""
        records = self.list_records(source=source, limit=500, offset=0, include_detections=False)
        ids = [r.record_id for r in records]
        try:
            idx = ids.index(record_id)
        except ValueError:
            return (None, None)
        prev_id = ids[idx - 1] if idx > 0 else None
        next_id = ids[idx + 1] if idx + 1 < len(ids) else None
        return (prev_id, next_id)

    def update_record_status(
        self,
        record_id: str,
        status: AuditStatus,
        *,
        steps: list[FlowStep] | None = None,
        summary: str | None = None,
        staging_id: str | None = None,
        export_id: str | None = None,
        browse_id: str | None = None,
        metadata_patch: dict[str, Any] | None = None,
    ) -> AuditRecord | None:
        """Update status, optional 5-step flow, and non-sensitive metadata for a record."""
        if metadata_patch is not None:
            _validate_no_forbidden_keys(metadata_patch, context="metadata_patch")

        with self._lock:
            existing = self.get_record(record_id)
            if existing is None:
                return None

            now = utc_now_iso()
            new_steps = steps if steps is not None else existing.steps
            if len(new_steps) > 5:
                raise ValueError("Audit flow summary supports at most 5 steps")
            new_summary = summary if summary is not None else existing.summary
            new_staging_id = staging_id if staging_id is not None else existing.staging_id
            new_export_id = export_id if export_id is not None else existing.export_id
            new_browse_id = browse_id if browse_id is not None else existing.browse_id
            new_metadata = dict(existing.metadata)
            if metadata_patch:
                new_metadata.update(metadata_patch)

            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    """
                    UPDATE audit_records
                    SET updated_at = ?, status = ?, summary = ?,
                        staging_id = ?, export_id = ?, browse_id = ?,
                        steps_json = ?, metadata_json = ?
                    WHERE record_id = ?
                    """,
                    (
                        now,
                        status,
                        new_summary,
                        new_staging_id,
                        new_export_id,
                        new_browse_id,
                        json.dumps([s.model_dump(mode="json") for s in new_steps], ensure_ascii=False),
                        json.dumps(new_metadata, ensure_ascii=False),
                        record_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return self.get_record(record_id)

    def toggle_detection_allow(
        self,
        record_id: str,
        token: str,
        allowed: bool,
    ) -> AuditRecord | None:
        """Toggle allowlist release ('不再遮此项') for a token and recompute record counts."""
        validate_placeholder_token(token)
        with self._lock:
            existing = self.get_record(record_id)
            if existing is None:
                return None

            found = False
            for det in existing.detections:
                if det.token == token:
                    det.allowed = allowed
                    found = True
                    break
            if not found:
                return None

            existing.recompute_counts()
            now = utc_now_iso()

            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    """
                    UPDATE audit_detections
                    SET allowed = ?
                    WHERE record_id = ? AND token = ?
                    """,
                    (1 if allowed else 0, record_id, token),
                )
                self._conn.execute(
                    """
                    UPDATE audit_records
                    SET updated_at = ?, total_masked_count = ?, category_counts_json = ?
                    WHERE record_id = ?
                    """,
                    (
                        now,
                        existing.total_masked_count,
                        json.dumps(existing.category_counts, ensure_ascii=False),
                        record_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return self.get_record(record_id)

    def upsert_detections(
        self,
        record_id: str,
        detections: Sequence[AuditDetectionEntry],
        *,
        sheet_counts_by_token: Mapping[str, Mapping[str, int]] | None = None,
    ) -> AuditRecord | None:
        """Merge placeholder detections into an existing audit record while keeping zero-plaintext invariants."""
        if not detections:
            return self.get_record(record_id)
        for det in detections:
            validate_placeholder_token(det.token)
        with self._lock:
            existing = self.get_record(record_id)
            if existing is None:
                return None

            raw_sheet_counts = existing.metadata.get("detection_sheet_counts")
            sheet_counts_meta: dict[str, dict[str, int]] = {}
            if isinstance(raw_sheet_counts, Mapping):
                for tok_key, sheet_entries in raw_sheet_counts.items():
                    if isinstance(sheet_entries, list):
                        sheet_counts_meta[str(tok_key)] = {
                            str(item["sheet"]): int(item["count"])
                            for item in sheet_entries
                            if isinstance(item, Mapping) and "sheet" in item and "count" in item
                        }
                    elif isinstance(sheet_entries, Mapping):
                        sheet_counts_meta[str(tok_key)] = {
                            str(s_name): int(s_cnt) for s_name, s_cnt in sheet_entries.items()
                        }

            by_token: dict[str, AuditDetectionEntry] = {d.token: d for d in existing.detections}
            for incoming in detections:
                incoming_sheets = (
                    sheet_counts_by_token.get(incoming.token)
                    if sheet_counts_by_token is not None
                    else None
                )
                prev = by_token.get(incoming.token)
                if prev is None:
                    entry_count = incoming.count
                    if incoming_sheets:
                        tok_sheets = {str(k): int(v) for k, v in incoming_sheets.items()}
                        sheet_counts_meta[incoming.token] = tok_sheets
                        entry_count = max(sum(tok_sheets.values()), incoming.count)
                    by_token[incoming.token] = AuditDetectionEntry(
                        token=incoming.token,
                        category=incoming.category,
                        detector=incoming.detector,
                        locations=list(incoming.locations)[:20],
                        count=entry_count,
                        allowed=incoming.allowed,
                    )
                else:
                    seen_locs = {
                        json.dumps(loc, sort_keys=True, ensure_ascii=False) for loc in prev.locations
                    }
                    merged_locs = list(prev.locations)
                    new_locs_added = 0
                    for loc in incoming.locations:
                        key = json.dumps(loc, sort_keys=True, ensure_ascii=False)
                        if key not in seen_locs:
                            new_locs_added += 1
                            seen_locs.add(key)
                            if len(merged_locs) < 20:
                                merged_locs.append(loc)
                    prev.locations = merged_locs
                    if incoming_sheets:
                        tok_sheets = dict(sheet_counts_meta.get(incoming.token) or {})
                        for s_name, s_cnt in incoming_sheets.items():
                            s_key = str(s_name)
                            tok_sheets[s_key] = max(int(tok_sheets.get(s_key, 0)), int(s_cnt))
                        sheet_counts_meta[incoming.token] = tok_sheets
                        prev.count = sum(tok_sheets.values())
                    elif new_locs_added > 0 and len(prev.locations) < 20:
                        prev.count += new_locs_added
                    else:
                        prev.count = max(prev.count, incoming.count)

            if sheet_counts_meta:
                # Store per-sheet counts as [{sheet, count}] lists so arbitrary sheet names
                # (e.g. "Raw", "Secret") never become JSON object keys in audit metadata.
                existing.metadata = {
                    **existing.metadata,
                    "detection_sheet_counts": {
                        tok_key: [
                            {"sheet": s_name, "count": s_cnt}
                            for s_name, s_cnt in sorted(s_map.items())
                        ]
                        for tok_key, s_map in sheet_counts_meta.items()
                    },
                }
            _validate_no_forbidden_keys(existing.metadata, context="audit_record.metadata")
            existing.detections = list(by_token.values())
            existing.recompute_counts()
            now = utc_now_iso()

            self._conn.execute("BEGIN")
            try:
                for det in existing.detections:
                    self._conn.execute(
                        """
                        INSERT INTO audit_detections (
                            record_id, token, category, detector, locations_json, count, allowed
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(record_id, token) DO UPDATE SET
                            category = excluded.category,
                            detector = excluded.detector,
                            locations_json = excluded.locations_json,
                            count = excluded.count
                        """,
                        (
                            record_id,
                            det.token,
                            det.category,
                            det.detector,
                            json.dumps(det.locations, ensure_ascii=False),
                            det.count,
                            1 if det.allowed else 0,
                        ),
                    )
                self._conn.execute(
                    """
                    UPDATE audit_records
                    SET updated_at = ?, total_masked_count = ?, category_counts_json = ?, metadata_json = ?
                    WHERE record_id = ?
                    """,
                    (
                        now,
                        existing.total_masked_count,
                        json.dumps(existing.category_counts, ensure_ascii=False),
                        json.dumps(existing.metadata, ensure_ascii=False),
                        record_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return self.get_record(record_id)

    def has_token_in_record(self, record_id: str, token: str) -> bool:
        """Verify that a placeholder token belongs to the specified audit record."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM audit_detections WHERE record_id = ? AND token = ? LIMIT 1",
                (record_id, token),
            ).fetchone()
            return row is not None

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# In-RAM PlaceholderVault (60-bit HMAC-SHA256 Base32, 200k LRU + Pinning + TTL)
# ---------------------------------------------------------------------------


class RevealResult(BaseModel):
    """Response model for explicit in-RAM placeholder reveal requests."""

    model_config = ConfigDict(extra="forbid")

    available: bool
    token: str
    kind: str | None = None
    plaintext: str | None = None
    reason: Literal["expired_or_restarted"] | None = None


@dataclass
class _VaultEntry:
    token: str
    kind: str
    plaintext: str
    created_at: float
    last_accessed_at: float
    dataset_ids: set[str] = field(default_factory=set)
    pin_ids: set[str] = field(default_factory=set)


class PlaceholderVault:
    """In-RAM-only placeholder vault with 60-bit Base32 tokens, 200k LRU, batch pinning, and TTL.

    Plaintext mappings exist strictly in process memory and are NEVER persisted to disk,
    SQLite, WAL, or logs. Restarting the daemon generates a fresh 32-byte session HMAC key
    and an empty vault, causing historical reveals to return available=False
    (reason='expired_or_restarted').
    """

    def __init__(
        self,
        *,
        max_entries: int = 200_000,
        session_ttl_seconds: float = 86_400.0,
        session_key: bytes | None = None,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if session_ttl_seconds <= 0:
            raise ValueError("session_ttl_seconds must be > 0")

        self._session_key: bytes = (
            session_key if session_key is not None else secrets.token_bytes(32)
        )
        if len(self._session_key) < 32:
            raise ValueError("session_key must be at least 32 bytes (256 bits)")

        self._max_entries = max_entries
        self._session_ttl_seconds = float(session_ttl_seconds)
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, _VaultEntry] = OrderedDict()
        self._reverse: dict[tuple[str, str], str] = {}
        self._pins: dict[str, set[str]] = {}

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def session_ttl_seconds(self) -> float:
        return self._session_ttl_seconds

    def _compute_token_candidate(self, kind: str, plaintext: str, attempt: int = 0) -> str:
        msg = f"{kind}\x00{plaintext}" if attempt == 0 else f"{kind}\x00{plaintext}\x00#{attempt}"
        digest = hmac.new(self._session_key, msg.encode("utf-8"), hashlib.sha256).digest()
        # 8 bytes = 64 bits -> 13 Base32 chars -> take first 12 chars = 60 bits of entropy.
        code = base64.b32encode(digest[:8]).decode("ascii").lower()[:12]
        return f"{{{{{kind}_{code}}}}}"

    def _is_expired(self, entry: _VaultEntry, now: float) -> bool:
        if entry.pin_ids:
            return False
        return (now - entry.last_accessed_at) >= self._session_ttl_seconds

    def _remove_entry_locked(self, token: str) -> None:
        entry = self._entries.pop(token, None)
        if entry is None:
            return
        rev_key = (entry.kind, entry.plaintext)
        if self._reverse.get(rev_key) == token:
            del self._reverse[rev_key]
        for pin_id in list(entry.pin_ids):
            pinned_set = self._pins.get(pin_id)
            if pinned_set is not None:
                pinned_set.discard(token)
                if not pinned_set:
                    del self._pins[pin_id]

    def _purge_expired_locked(self, now: float) -> int:
        expired_tokens = [
            token for token, entry in self._entries.items() if self._is_expired(entry, now)
        ]
        for token in expired_tokens:
            self._remove_entry_locked(token)
        return len(expired_tokens)

    def _evict_if_needed_locked(self, now: float) -> int:
        evicted = self._purge_expired_locked(now)
        if len(self._entries) <= self._max_entries:
            return evicted

        # Scan from least-recently-used head, never evicting pinned active-batch entries.
        candidates = list(self._entries.keys())
        for token in candidates:
            if len(self._entries) <= self._max_entries:
                break
            entry = self._entries.get(token)
            if entry is None or entry.pin_ids:
                continue
            self._remove_entry_locked(token)
            evicted += 1

        if len(self._entries) > self._max_entries:
            logger.warning(
                "PlaceholderVault has %d pinned entries exceeding nominal capacity %d; "
                "deferring eviction until active batches unpin.",
                len(self._entries),
                self._max_entries,
            )
        return evicted

    def register(
        self,
        kind: str,
        canonical_plaintext: str,
        *,
        dataset_id: str | None = None,
        pin_id: str | None = None,
    ) -> str:
        """Deterministically mint or reuse a 60-bit placeholder token for plaintext in RAM."""
        norm_kind = kind.strip().upper()
        if not _KIND_RE.match(norm_kind):
            raise ValueError(f"Invalid placeholder kind '{kind}'")

        now = time.monotonic()
        rev_key = (norm_kind, canonical_plaintext)

        with self._lock:
            existing_token = self._reverse.get(rev_key)
            if existing_token is not None:
                entry = self._entries.get(existing_token)
                if entry is not None and not self._is_expired(entry, now):
                    entry.last_accessed_at = now
                    if dataset_id:
                        entry.dataset_ids.add(dataset_id)
                    if pin_id:
                        entry.pin_ids.add(pin_id)
                        self._pins.setdefault(pin_id, set()).add(existing_token)
                    self._entries.move_to_end(existing_token)
                    return existing_token
                if entry is not None:
                    self._remove_entry_locked(existing_token)

            attempt = 0
            while True:
                token = self._compute_token_candidate(norm_kind, canonical_plaintext, attempt)
                occupant = self._entries.get(token)
                if occupant is None:
                    break
                if occupant.kind == norm_kind and occupant.plaintext == canonical_plaintext:
                    break
                if self._is_expired(occupant, now):
                    self._remove_entry_locked(token)
                    break
                attempt += 1

            entry = _VaultEntry(
                token=token,
                kind=norm_kind,
                plaintext=canonical_plaintext,
                created_at=now,
                last_accessed_at=now,
            )
            if dataset_id:
                entry.dataset_ids.add(dataset_id)
            if pin_id:
                entry.pin_ids.add(pin_id)
                self._pins.setdefault(pin_id, set()).add(token)

            self._entries[token] = entry
            self._entries.move_to_end(token)
            self._reverse[rev_key] = token
            self._evict_if_needed_locked(now)
            return token

    def pin_batch(self, pin_id: str, tokens: Iterable[str]) -> int:
        """Pin tokens under an active batch/staging ID so LRU/TTL never evicts them mid-run."""
        count = 0
        now = time.monotonic()
        with self._lock:
            pin_set = self._pins.setdefault(pin_id, set())
            for token in tokens:
                entry = self._entries.get(token)
                if entry is None or self._is_expired(entry, now):
                    continue
                entry.pin_ids.add(pin_id)
                entry.last_accessed_at = now
                pin_set.add(token)
                self._entries.move_to_end(token)
                count += 1
            if not pin_set:
                self._pins.pop(pin_id, None)
        return count

    def unpin_batch(self, pin_id: str) -> int:
        """Release all pins held by a completed or discarded batch/staging."""
        now = time.monotonic()
        with self._lock:
            pinned_tokens = self._pins.pop(pin_id, None)
            if not pinned_tokens:
                return 0
            released = 0
            for token in pinned_tokens:
                entry = self._entries.get(token)
                if entry is not None:
                    entry.pin_ids.discard(pin_id)
                    entry.last_accessed_at = now
                    released += 1
            self._evict_if_needed_locked(now)
            return released

    @contextmanager
    def pinned_batch(self, pin_id: str) -> Iterator[str]:
        """Context manager that guarantees unpinning a batch on exit."""
        try:
            yield pin_id
        finally:
            self.unpin_batch(pin_id)

    def reveal(self, token: str) -> RevealResult:
        """Explicitly resolve in-RAM plaintext for a placeholder token.

        Returns available=False with reason='expired_or_restarted' if the token
        is not resident, expired, evicted, or from a prior daemon process.
        """
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(token)
            if entry is None:
                return RevealResult(
                    available=False,
                    token=token,
                    reason="expired_or_restarted",
                )
            if self._is_expired(entry, now):
                self._remove_entry_locked(token)
                return RevealResult(
                    available=False,
                    token=token,
                    reason="expired_or_restarted",
                )
            entry.last_accessed_at = now
            self._entries.move_to_end(token)
            return RevealResult(
                available=True,
                token=token,
                kind=entry.kind,
                plaintext=entry.plaintext,
                reason=None,
            )

    def resolve_for_row(
        self,
        token: str,
        allowed_tokens: set[str] | frozenset[str],
    ) -> str | None:
        """Row-scoped restoration helper: only restores tokens authorized for this row."""
        if token not in allowed_tokens:
            return None
        result = self.reveal(token)
        return result.plaintext if result.available else None

    def purge_dataset(self, dataset_id: str) -> int:
        """Unpin and purge entries owned exclusively by a deleted dataset."""
        removed = 0
        with self._lock:
            self.unpin_batch(dataset_id)
            for token in list(self._entries.keys()):
                entry = self._entries.get(token)
                if entry is None:
                    continue
                if dataset_id in entry.dataset_ids:
                    entry.dataset_ids.discard(dataset_id)
                    if not entry.dataset_ids and not entry.pin_ids:
                        self._remove_entry_locked(token)
                        removed += 1
        return removed

    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_expired_locked(time.monotonic())

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._reverse.clear()
            self._pins.clear()

    def stats(self) -> dict[str, int]:
        """Return safe non-sensitive operational metrics for health/monitoring."""
        with self._lock:
            pinned_entries = sum(1 for entry in self._entries.values() if entry.pin_ids)
            return {
                "entries": len(self._entries),
                "pinned_entries": pinned_entries,
                "active_pins": len(self._pins),
                "capacity": self._max_entries,
            }
