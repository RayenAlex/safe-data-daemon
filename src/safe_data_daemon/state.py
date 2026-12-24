"""In-memory registries for datasets, stagings, exports, browse views, and shared app state."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .audit_store import AuditStore, PlaceholderVault
from .config import DaemonConfig, RuntimeInfo, utc_now_iso

logger = logging.getLogger(__name__)

TierMode = Literal["L1", "L2"]
WriteMode = Literal["insert", "upsert"]
StagingStatus = Literal["pending_review", "committing", "committed", "discarded", "failed"]


class StateNotInitializedError(RuntimeError):
    """Raised when get_state() is called before init_state()."""


class StagingHashMismatchError(ValueError):
    """Raised when approve-commit presents a staging_hash that does not match the frozen snapshot."""


class StagingStateConflictError(ValueError):
    """Raised when an operation conflicts with the current staging lifecycle status."""


def new_dataset_id() -> str:
    return f"ds_{secrets.token_hex(8)}"


def new_staging_id() -> str:
    return f"stg_{secrets.token_hex(8)}"


def new_export_id() -> str:
    return f"exp_{secrets.token_hex(8)}"


def new_browse_id() -> str:
    return f"brw_{secrets.token_hex(8)}"


def new_record_id() -> str:
    return f"rec_{secrets.token_hex(8)}"


def new_ticket_id() -> str:
    return f"tkt_{secrets.token_hex(16)}"


def compute_commit_id(staging_id: str, staging_hash: str) -> str:
    """Compute the deterministic idempotency commit key sha256(staging_id + ':' + staging_hash)."""
    return hashlib.sha256(f"{staging_id}:{staging_hash}".encode("utf-8")).hexdigest()


def _safe_unlink_under(path: Path, root: Path) -> bool:
    """Delete a file only if it resolves strictly inside root (defends against path traversal)."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_path = path.resolve(strict=False)
        resolved_path.relative_to(resolved_root)
    except ValueError:
        logger.warning("Refusing to unlink '%s' outside Vault root '%s'", path, root)
        return False

    try:
        if resolved_path.exists() and resolved_path.is_file():
            resolved_path.unlink()
            return True
    except OSError as exc:
        logger.warning("Failed to unlink '%s': %s", resolved_path, exc)
    return False


@dataclass
class DatasetRecord:
    """In-memory descriptor for an uploaded .xlsx dataset confined inside the Vault."""

    dataset_id: str
    filename: str
    vault_xlsx_path: Path
    duckdb_path: Path
    tier: TierMode = "L1"
    sheets: list[dict[str, Any]] = field(default_factory=list)
    sensitive_columns: dict[str, list[str]] = field(default_factory=dict)
    allowlist: set[str] = field(default_factory=set)
    custom_terms: list[dict[str, Any]] = field(default_factory=list)
    dummy_twin: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    total_rows: int = 0
    formula_warnings: list[str] = field(default_factory=list)
    audit_record_id: str | None = None
    policy_revision: int = 1
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_safe_metadata(self) -> dict[str, Any]:
        """Return safe dataset metadata with zero disk paths or raw cell values."""
        return {
            "dataset_id": self.dataset_id,
            "filename": self.filename,
            "tier": self.tier,
            "sheets": self.sheets,
            "sensitive_columns": self.sensitive_columns,
            "allowlist": sorted(self.allowlist),
            "custom_terms": self.custom_terms,
            "total_rows": self.total_rows,
            "formula_warnings": self.formula_warnings,
            "audit_record_id": self.audit_record_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class StagingRecord:
    """In-memory descriptor for a local Staging snapshot awaiting human Maker-Checker review."""

    staging_id: str
    dataset_id: str
    staging_hash: str
    target_connection: str
    target_table: str
    write_mode: WriteMode
    staging_table_name: str
    duckdb_path: Path
    # Where the write account of target_connection lived when the staging was created; a commit is refused
    # while the connection no longer writes there.
    target_fingerprint: str = ""
    commit_id: str = ""
    status: StagingStatus = "pending_review"
    stats: dict[str, Any] = field(default_factory=dict)
    sdc_error_clusters: list[dict[str, Any]] = field(default_factory=list)
    diff_rows: list[dict[str, Any]] = field(default_factory=list)
    commit_result: dict[str, Any] | None = None
    audit_record_id: str | None = None
    policy_revision: int = 1
    created_at: str = field(default_factory=utc_now_iso)
    committed_at: str | None = None

    def __post_init__(self) -> None:
        if not self.commit_id:
            self.commit_id = compute_commit_id(self.staging_id, self.staging_hash)

    def to_mcp_summary(self) -> dict[str, Any]:
        """Canonical FR-2 MCP return whitelist: opaque ID, hash, stats, SDC clusters only."""
        return {
            "stagingId": self.staging_id,
            "stagingHash": self.staging_hash,
            "stats": {
                "totalRows": int(self.stats.get("totalRows", 0)),
                "insertCount": int(self.stats.get("insertCount", 0)),
                "updateCount": int(self.stats.get("updateCount", 0)),
                "regexHitRate": float(self.stats.get("regexHitRate", 0.0)),
                "qllmCalls": int(self.stats.get("qllmCalls", 0)),
            },
            "sdcErrorClusters": list(self.sdc_error_clusters),
        }

    def to_panel_summary(self) -> dict[str, Any]:
        """Safe panel summary (no Vault disk path)."""
        return {
            "staging_id": self.staging_id,
            "dataset_id": self.dataset_id,
            "staging_hash": self.staging_hash,
            "commit_id": self.commit_id,
            "target_connection": self.target_connection,
            "target_table": self.target_table,
            "write_mode": self.write_mode,
            "status": self.status,
            "stats": dict(self.stats),
            "sdc_error_clusters": list(self.sdc_error_clusters),
            "commit_result": self.commit_result,
            "audit_record_id": self.audit_record_id,
            "created_at": self.created_at,
            "committed_at": self.committed_at,
        }


@dataclass
class ExportRecord:
    """In-memory descriptor for a db_export_xlsx output confined in vault/exports/."""

    export_id: str
    connection: str
    file_path: Path
    download_filename: str
    row_count: int
    columns: list[str]
    duration_ms: float
    audit_record_id: str | None = None
    policy_revision: int = 1
    created_at: str = field(default_factory=utc_now_iso)

    def to_mcp_summary(self) -> dict[str, Any]:
        """Canonical FR-2 MCP return whitelist: zero disk paths, zero capability URLs."""
        return {
            "ok": True,
            "exportId": self.export_id,
            "rowCount": self.row_count,
            "columns": list(self.columns),
            "durationMs": round(self.duration_ms, 2),
        }


@dataclass
class DownloadTicket:
    """Short-lived single-use download ticket for streaming vault exports to panel clients."""

    ticket: str
    export_id: str
    expires_at_monotonic: float
    used: bool = False


@dataclass
class BrowseViewRecord:
    """In-RAM plaintext read-only view for panel-authenticated GET /view/:browseId."""

    browse_id: str
    connection: str
    sql_summary: str
    columns: list[str]
    rows: list[list[Any]]
    row_count: int
    duration_ms: float
    expires_at_monotonic: float
    audit_record_id: str | None = None
    policy_revision: int = 1
    created_at: str = field(default_factory=utc_now_iso)

    def to_mcp_summary(self) -> dict[str, Any]:
        """Canonical FR-2 MCP return whitelist: zero business rows, zero capability URLs."""
        return {
            "browseId": self.browse_id,
            "rowCount": self.row_count,
            "columns": list(self.columns),
            "durationMs": round(self.duration_ms, 2),
        }


class DaemonState:
    """Shared thread-safe in-memory state for the single-instance safe-data-daemon."""

    def __init__(
        self,
        config: DaemonConfig,
        runtime_info: RuntimeInfo | None = None,
        *,
        max_browse_views: int = 100,
        browse_view_ttl_seconds: float = 3600.0,
        download_ticket_ttl_seconds: float = 60.0,
    ) -> None:
        self.config = config
        self.runtime_info = runtime_info
        self.audit_store = AuditStore(config.audit_db_path)
        self.vault = PlaceholderVault(
            max_entries=config.masking_rules.vault_lru_capacity,
            session_ttl_seconds=float(config.masking_rules.vault_session_ttl_seconds),
        )

        self.started_at = utc_now_iso()
        self.started_monotonic = time.monotonic()

        self._lock = threading.RLock()
        self._datasets: dict[str, DatasetRecord] = {}
        self._stagings: dict[str, StagingRecord] = {}
        self._exports: dict[str, ExportRecord] = {}
        self._download_tickets: dict[str, DownloadTicket] = {}
        self._browse_views: OrderedDict[str, BrowseViewRecord] = OrderedDict()
        self._session_allowlist: set[str] = set()

        self._max_browse_views = max(1, max_browse_views)
        self._browse_view_ttl_seconds = float(browse_view_ttl_seconds)
        self._download_ticket_ttl_seconds = float(download_ticket_ttl_seconds)

    # -- Dataset registry -----------------------------------------------------

    def register_dataset(self, record: DatasetRecord) -> DatasetRecord:
        with self._lock:
            self._datasets[record.dataset_id] = record
            return record

    def get_dataset(self, dataset_id: str) -> DatasetRecord | None:
        with self._lock:
            return self._datasets.get(dataset_id)

    def list_datasets(self) -> list[DatasetRecord]:
        with self._lock:
            return list(self._datasets.values())

    def update_dataset_policy(
        self,
        dataset_id: str,
        *,
        tier: TierMode | None = None,
        sensitive_columns: dict[str, list[str]] | None = None,
        allowlist: list[str] | set[str] | None = None,
        custom_terms: list[dict[str, Any]] | None = None,
    ) -> DatasetRecord | None:
        with self._lock:
            ds = self._datasets.get(dataset_id)
            if ds is None:
                return None
            if tier is not None:
                ds.tier = tier
            if sensitive_columns is not None:
                ds.sensitive_columns = {k: list(v) for k, v in sensitive_columns.items()}
            if allowlist is not None:
                ds.allowlist = {term.strip() for term in allowlist if term and term.strip()}
            if custom_terms is not None:
                ds.custom_terms = list(custom_terms)
            ds.policy_revision += 1
            ds.updated_at = utc_now_iso()
            return ds

    def is_dataset_l2_authorized(
        self,
        dataset_id: str,
        *,
        expected_policy_revision: int | None = None,
    ) -> bool:
        """Check whether a dataset still exists, remains L2-authorized, and matches the bound policy revision."""
        with self._lock:
            ds = self._datasets.get(dataset_id)
            if ds is None or ds.tier != "L2":
                return False
            if expected_policy_revision is not None and ds.policy_revision != expected_policy_revision:
                return False
            return True

    def delete_dataset(self, dataset_id: str) -> bool:
        """Remove dataset files from Vault, drop related stagings, and purge in-RAM vault mappings."""
        with self._lock:
            ds = self._datasets.get(dataset_id)
            if ds is None:
                return False
            for stg in self._stagings.values():
                if stg.dataset_id == dataset_id and stg.status == "committing":
                    raise StagingStateConflictError(
                        f"Dataset '{dataset_id}' has staging '{stg.staging_id}' currently committing"
                    )
            self._datasets.pop(dataset_id, None)

            # Discard & clean up any stagings tied to this dataset.
            for stg_id in [
                sid for sid, stg in self._stagings.items() if stg.dataset_id == dataset_id
            ]:
                stg = self._stagings.pop(stg_id)
                self.vault.unpin_batch(stg.staging_id)
                if stg.duckdb_path != ds.duckdb_path:
                    _safe_unlink_under(stg.duckdb_path, self.config.vault_dir)
                    _safe_unlink_under(Path(f"{stg.duckdb_path}.wal"), self.config.vault_dir)

            # Remove Vault incoming .xlsx and isolated DuckDB files.
            _safe_unlink_under(ds.vault_xlsx_path, self.config.vault_dir)
            _safe_unlink_under(ds.duckdb_path, self.config.vault_dir)
            _safe_unlink_under(Path(f"{ds.duckdb_path}.wal"), self.config.vault_dir)

            self.vault.purge_dataset(dataset_id)
            return True

    # -- Staging registry -----------------------------------------------------

    def register_staging(self, record: StagingRecord) -> StagingRecord:
        with self._lock:
            self._stagings[record.staging_id] = record
            return record

    def get_staging(self, staging_id: str) -> StagingRecord | None:
        with self._lock:
            return self._stagings.get(staging_id)

    def list_stagings(self, *, dataset_id: str | None = None) -> list[StagingRecord]:
        with self._lock:
            if dataset_id is None:
                return list(self._stagings.values())
            return [s for s in self._stagings.values() if s.dataset_id == dataset_id]

    def verify_staging_for_commit(
        self,
        staging_id: str,
        staging_hash: str,
        client_commit_id: str | None = None,
    ) -> StagingRecord:
        """Validate staging existence, hash match, optional client commit_id, and status."""
        with self._lock:
            stg = self._stagings.get(staging_id)
            if stg is None:
                raise KeyError(f"Staging '{staging_id}' not found")
            if not hmac.compare_digest(stg.staging_hash, staging_hash):
                raise StagingHashMismatchError(
                    f"staging_hash mismatch for '{staging_id}'; reload diff and re-approve"
                )
            expected_commit_id = compute_commit_id(staging_id, stg.staging_hash)
            if client_commit_id is not None and not hmac.compare_digest(
                client_commit_id, expected_commit_id
            ):
                raise StagingHashMismatchError(
                    f"commit_id mismatch for '{staging_id}'; expected deterministic commit_id"
                )
            if stg.status == "discarded":
                raise StagingStateConflictError(f"Staging '{staging_id}' was already discarded")
            return stg

    def claim_staging_for_commit(
        self,
        staging_id: str,
        staging_hash: str,
        client_commit_id: str | None = None,
    ) -> tuple[StagingRecord, bool]:
        """Atomically claim a pending staging for commit (`pending_review -> committing`).

        Returns `(staging, already_committed)`. Rejects concurrent discard/commit/delete races.
        """
        with self._lock:
            stg = self.verify_staging_for_commit(
                staging_id,
                staging_hash,
                client_commit_id=client_commit_id,
            )
            if stg.status == "committed" and stg.commit_result is not None:
                return stg, True
            if stg.status == "committing":
                raise StagingStateConflictError(
                    f"Staging '{staging_id}' commit is already in progress"
                )
            stg.status = "committing"
            return stg, False

    def release_staging_commit_claim(self, staging_id: str) -> None:
        """Restore `committing -> pending_review` when an atomic commit rolled back or failed."""
        with self._lock:
            stg = self._stagings.get(staging_id)
            if stg is not None and stg.status == "committing":
                stg.status = "pending_review"

    def mark_staging_committed(
        self,
        staging_id: str,
        staging_hash: str,
        commit_result: dict[str, Any],
    ) -> StagingRecord:
        """Freeze a staging snapshot as committed and unpin its placeholder batch."""
        with self._lock:
            stg = self.verify_staging_for_commit(staging_id, staging_hash)
            if stg.status == "committed" and stg.commit_result is not None:
                return stg
            stg.status = "committed"
            stg.committed_at = utc_now_iso()
            stg.commit_result = dict(commit_result)
            self.vault.unpin_batch(staging_id)
            return stg

    def discard_staging(self, staging_id: str) -> StagingRecord | None:
        """Discard a pending staging without touching any target database."""
        with self._lock:
            stg = self._stagings.get(staging_id)
            if stg is None:
                return None
            if stg.status == "committed":
                raise StagingStateConflictError(
                    f"Staging '{staging_id}' is already committed and cannot be discarded"
                )
            if stg.status == "committing":
                raise StagingStateConflictError(
                    f"Staging '{staging_id}' commit is currently in progress and cannot be discarded"
                )
            stg.status = "discarded"
            stg.diff_rows.clear()
            self.vault.unpin_batch(staging_id)
            return stg

    # -- Export & Single-Use Download Ticket registry -------------------------

    def register_export(self, record: ExportRecord) -> ExportRecord:
        with self._lock:
            self._exports[record.export_id] = record
            return record

    def get_export(self, export_id: str) -> ExportRecord | None:
        with self._lock:
            return self._exports.get(export_id)

    def list_exports(self) -> list[ExportRecord]:
        with self._lock:
            return list(self._exports.values())

    def _purge_expired_tickets_locked(self, now: float) -> None:
        expired = [
            tid
            for tid, tkt in self._download_tickets.items()
            if tkt.used or now >= tkt.expires_at_monotonic
        ]
        for tid in expired:
            del self._download_tickets[tid]

    def issue_download_ticket(
        self,
        export_id: str,
        *,
        ttl_seconds: float | None = None,
    ) -> DownloadTicket | None:
        """Issue a short-lived single-use download ticket for an existing export."""
        now = time.monotonic()
        ttl = self._download_ticket_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        with self._lock:
            self._purge_expired_tickets_locked(now)
            if export_id not in self._exports:
                return None
            ticket = DownloadTicket(
                ticket=new_ticket_id(),
                export_id=export_id,
                expires_at_monotonic=now + max(1.0, ttl),
            )
            self._download_tickets[ticket.ticket] = ticket
            return ticket

    def consume_download_ticket(self, export_id: str, ticket: str) -> ExportRecord | None:
        """Atomically consume a single-use download ticket and return its ExportRecord."""
        now = time.monotonic()
        with self._lock:
            self._purge_expired_tickets_locked(now)
            tkt = self._download_tickets.get(ticket)
            if tkt is None or tkt.used or tkt.export_id != export_id:
                return None
            if now >= tkt.expires_at_monotonic:
                del self._download_tickets[ticket]
                return None
            tkt.used = True
            del self._download_tickets[ticket]
            return self._exports.get(export_id)

    # -- Browse View registry -------------------------------------------------

    def _purge_expired_browse_views_locked(self, now: float) -> None:
        expired = [
            bid
            for bid, view in self._browse_views.items()
            if now >= view.expires_at_monotonic
        ]
        for bid in expired:
            del self._browse_views[bid]

    def register_browse_view(
        self,
        *,
        connection: str,
        sql_summary: str,
        columns: list[str],
        rows: list[list[Any]],
        duration_ms: float,
        browse_id: str | None = None,
        audit_record_id: str | None = None,
        ttl_seconds: float | None = None,
    ) -> BrowseViewRecord:
        now = time.monotonic()
        ttl = self._browse_view_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        record = BrowseViewRecord(
            browse_id=browse_id or new_browse_id(),
            connection=connection,
            sql_summary=sql_summary,
            columns=list(columns),
            rows=[list(r) for r in rows],
            row_count=len(rows),
            duration_ms=duration_ms,
            expires_at_monotonic=now + max(1.0, ttl),
            audit_record_id=audit_record_id,
        )
        with self._lock:
            self._purge_expired_browse_views_locked(now)
            self._browse_views[record.browse_id] = record
            self._browse_views.move_to_end(record.browse_id)
            while len(self._browse_views) > self._max_browse_views:
                self._browse_views.popitem(last=False)
        return record

    def get_browse_view(self, browse_id: str) -> BrowseViewRecord | None:
        now = time.monotonic()
        with self._lock:
            view = self._browse_views.get(browse_id)
            if view is None:
                return None
            if now >= view.expires_at_monotonic:
                del self._browse_views[browse_id]
                return None
            self._browse_views.move_to_end(browse_id)
            return view

    def list_browse_views(self) -> list[BrowseViewRecord]:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_browse_views_locked(now)
            return list(self._browse_views.values())

    # -- Operational snapshot & teardown --------------------------------------

    def health_metrics(self) -> dict[str, Any]:
        with self._lock:
            vault_stats = self.vault.stats()
            return {
                "datasets": len(self._datasets),
                "stagings": len(self._stagings),
                "exports": len(self._exports),
                "browse_views": len(self._browse_views),
                "vault_entries": vault_stats["entries"],
                "vault_pinned_entries": vault_stats["pinned_entries"],
                "uptime_seconds": round(time.monotonic() - self.started_monotonic, 3),
            }

    def add_allowed_term(self, term: str) -> None:
        cleaned = term.strip()
        if cleaned:
            with self._lock:
                self._session_allowlist.add(cleaned)

    def remove_allowed_term(self, term: str) -> None:
        cleaned = term.strip()
        if cleaned:
            with self._lock:
                self._session_allowlist.discard(cleaned)

    def is_term_allowed(self, term: str) -> bool:
        with self._lock:
            return term in self._session_allowlist

    def list_allowed_terms(self) -> set[str]:
        with self._lock:
            return set(self._session_allowlist)

    def shutdown(self) -> None:
        """Cleanly wipe in-RAM sensitive maps/views and close SQLite audit store."""
        with self._lock:
            self.vault.clear()
            self._browse_views.clear()
            self._download_tickets.clear()
            self._session_allowlist.clear()
            self.audit_store.close()


# ---------------------------------------------------------------------------
# Process-Wide Singleton Accessors
# ---------------------------------------------------------------------------

_state_lock = threading.RLock()
_active_state: DaemonState | None = None


def init_state(
    config: DaemonConfig,
    runtime_info: RuntimeInfo | None = None,
    **kwargs: Any,
) -> DaemonState:
    """Initialize (or replace) the process-wide DaemonState singleton."""
    global _active_state
    with _state_lock:
        if _active_state is not None:
            _active_state.shutdown()
        _active_state = DaemonState(config=config, runtime_info=runtime_info, **kwargs)
        return _active_state


def get_state() -> DaemonState:
    """Return the active DaemonState singleton, raising if not yet initialized."""
    with _state_lock:
        if _active_state is None:
            raise StateNotInitializedError(
                "DaemonState has not been initialized; call init_state() first."
            )
        return _active_state


def reset_state() -> None:
    """Shut down and clear the process-wide DaemonState singleton."""
    global _active_state
    with _state_lock:
        if _active_state is not None:
            try:
                _active_state.shutdown()
            finally:
                _active_state = None
