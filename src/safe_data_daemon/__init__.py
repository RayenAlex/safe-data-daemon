"""Safe Data Daemon — local single-instance data isolation daemon."""

from __future__ import annotations

import importlib
from typing import Any

__version__ = "0.1.0"

from .audit_store import (
    PLACEHOLDER_TOKEN_RE,
    AuditDetectionEntry,
    AuditPolicyError,
    AuditRecord,
    AuditStore,
    FlowStep,
    PlaceholderVault,
    RevealResult,
)
from .config import (
    LOOPBACK_HOST,
    ConfigValidationError,
    ConnectionsConfig,
    DaemonConfig,
    DatabaseConnectionConfig,
    MaskingRulesConfig,
    QllmBackendConfig,
    QllmBackendsConfig,
    RuntimeInfo,
    WslMountPathError,
    classify_token,
    generate_token,
    load_config,
    read_runtime_info,
    remove_runtime_info,
    resolve_default_data_dir,
    write_runtime_info,
)
from .state import (
    BrowseViewRecord,
    DaemonState,
    DatasetRecord,
    DownloadTicket,
    ExportRecord,
    StagingHashMismatchError,
    StagingRecord,
    StagingStateConflictError,
    StateNotInitializedError,
    compute_commit_id,
    get_state,
    init_state,
    new_browse_id,
    new_dataset_id,
    new_export_id,
    new_record_id,
    new_staging_id,
    new_ticket_id,
    reset_state,
)

# Lazy-exported daemon symbols so `python -m safe_data_daemon.daemon` never triggers runpy RuntimeWarning.
_DAEMON_EXPORTS = frozenset(
    {
        "DaemonLockError",
        "create_app",
        "discover_running_daemon",
        "probe_daemon_health",
        "require_any_auth",
        "require_bridge_auth",
        "require_panel_auth",
        "run_daemon",
        "stop_running_daemon",
    }
)


def __getattr__(name: str) -> Any:
    if name in _DAEMON_EXPORTS:
        mod = importlib.import_module(".daemon", __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "__version__",
    "LOOPBACK_HOST",
    "PLACEHOLDER_TOKEN_RE",
    "AuditDetectionEntry",
    "AuditPolicyError",
    "AuditRecord",
    "AuditStore",
    "BrowseViewRecord",
    "ConfigValidationError",
    "ConnectionsConfig",
    "DaemonConfig",
    "DaemonLockError",
    "DaemonState",
    "DatabaseConnectionConfig",
    "DatasetRecord",
    "DownloadTicket",
    "ExportRecord",
    "FlowStep",
    "MaskingRulesConfig",
    "PlaceholderVault",
    "QllmBackendConfig",
    "QllmBackendsConfig",
    "RevealResult",
    "RuntimeInfo",
    "StagingHashMismatchError",
    "StagingRecord",
    "StagingStateConflictError",
    "StateNotInitializedError",
    "WslMountPathError",
    "classify_token",
    "compute_commit_id",
    "create_app",
    "discover_running_daemon",
    "generate_token",
    "get_state",
    "init_state",
    "load_config",
    "new_browse_id",
    "new_dataset_id",
    "new_export_id",
    "new_record_id",
    "new_staging_id",
    "new_ticket_id",
    "probe_daemon_health",
    "read_runtime_info",
    "remove_runtime_info",
    "require_any_auth",
    "require_bridge_auth",
    "require_panel_auth",
    "reset_state",
    "resolve_default_data_dir",
    "run_daemon",
    "stop_running_daemon",
    "write_runtime_info",
]
