"""Host-owned singleton daemon entrypoint, cross-platform filelock, and FastAPI app."""

from __future__ import annotations

import argparse
import ctypes
import importlib
import json
import logging
import os
import signal
import socket
import sys
import time
from collections.abc import Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from filelock import FileLock, Timeout as FileLockTimeout

from . import __version__
from .config import (
    LOOPBACK_HOST,
    DaemonConfig,
    RuntimeInfo,
    classify_token,
    generate_token,
    load_config,
    read_runtime_info,
    remove_runtime_info,
    utc_now_iso,
    write_runtime_info,
)
from .db_service import DbService
from .engine.l2_extract_worker import L2DedupCache, L2ExtractWorker
from .masking import AstrLinkGuardRunner, MaskingPipeline
from .state import DaemonState, init_state, reset_state

logger = logging.getLogger(__name__)

AuthRole = Literal["panel", "bridge"]

DEFAULT_LOCK_TIMEOUT_SECONDS = 5.0
DEFAULT_HEALTH_PROBE_TIMEOUT_SECONDS = 2.0
ALIVE_PID_GRACE_SECONDS = 3.0


class DaemonLockError(RuntimeError):
    """Raised when singleton acquisition fails without stealing a live daemon lock."""


# ---------------------------------------------------------------------------
# Cross-Platform PID Liveness & Authenticated Loopback Health Probe
# ---------------------------------------------------------------------------


def is_pid_alive(pid: int) -> bool:
    """Cross-platform check for whether a local OS PID is still alive."""
    if pid <= 0:
        return False

    if sys.platform == "win32":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            # ERROR_ACCESS_DENIED (5) means process exists under another token/privilege.
            return ctypes.GetLastError() == 5
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def probe_daemon_health(
    runtime_info: RuntimeInfo,
    *,
    role: AuthRole = "panel",
    timeout: float = DEFAULT_HEALTH_PROBE_TIMEOUT_SECONDS,
) -> dict[str, Any] | None:
    """Probe GET /health over 127.0.0.1 with explicit proxy bypass (trust_env=False)."""
    token = runtime_info.panel_token if role == "panel" else runtime_info.bridge_token
    url = f"{runtime_info.base_url}/health"
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code != 200:
            return None
        payload = resp.json()
        if isinstance(payload, dict) and payload.get("status") == "ok":
            return payload
        return None
    except (httpx.HTTPError, ValueError, OSError):
        return None


def bind_loopback_socket(host: str = LOOPBACK_HOST, port: int = 0) -> socket.socket:
    """Bind a TCP listening socket strictly on 127.0.0.1 before writing runtime.json."""
    if host != LOOPBACK_HOST:
        raise ValueError(f"Daemon must bind exclusively to {LOOPBACK_HOST}, got '{host}'")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(128)
    sock.set_inheritable(False)
    return sock


# ---------------------------------------------------------------------------
# Split Bearer Token Authentication Dependencies (panel_token vs bridge_token)
# ---------------------------------------------------------------------------


def _extract_bearer_token(request: Request) -> str | None:
    auth_header = request.headers.get("authorization")
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def _get_app_state(request: Request) -> DaemonState:
    daemon_state: DaemonState | None = getattr(request.app.state, "daemon", None)
    if daemon_state is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Daemon state is not initialized",
        )
    return daemon_state


def _authenticate_request(
    request: Request,
    *,
    allowed_roles: tuple[AuthRole, ...],
) -> AuthRole:
    state = _get_app_state(request)
    if state.runtime_info is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Daemon runtime tokens are not configured",
        )
    token = _extract_bearer_token(request)
    role = classify_token(token, state.runtime_info)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Token role '{role}' is not permitted on this endpoint",
        )
    request.state.auth_role = role
    return role


def require_panel_auth(request: Request) -> AuthRole:
    """FastAPI dependency: strictly requires panel_token (rejects bridge_token with 403)."""
    return _authenticate_request(request, allowed_roles=("panel",))


def require_bridge_auth(request: Request) -> AuthRole:
    """FastAPI dependency: strictly requires bridge_token (rejects panel_token with 403)."""
    return _authenticate_request(request, allowed_roles=("bridge",))


def require_any_auth(request: Request) -> AuthRole:
    """FastAPI dependency: accepts either panel_token or bridge_token (used for /health)."""
    return _authenticate_request(request, allowed_roles=("panel", "bridge"))


async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 details without the submitted input.

    Pydantic reports the whole body as the `input` of a missing-field error, so the default response
    would echo a connection password straight back to the client.
    """
    errors = [
        {key: value for key, value in error.items() if key != "input"} for error in exc.errors() if isinstance(error, dict)
    ]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})


# ---------------------------------------------------------------------------
# FastAPI App Factory & Clean Optional Router Mounting
# ---------------------------------------------------------------------------


def _import_optional_module(module_name: str) -> Any | None:
    """Import an optional sibling module without hiding internal import errors."""
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name == module_name:
            logger.debug("Optional router module '%s' is not present yet; skipping mount.", module_name)
            return None
        raise


def _mount_panel_router(app: FastAPI) -> bool:
    """Mount panel_api router protected by panel_token when present."""
    mod = _import_optional_module("safe_data_daemon.panel_api")
    if mod is None:
        return False

    if hasattr(mod, "register_panel_routes"):
        mod.register_panel_routes(app, require_panel_auth=require_panel_auth)
        return True

    router = mod.create_panel_router() if hasattr(mod, "create_panel_router") else getattr(mod, "router", None)
    if isinstance(router, APIRouter):
        deps = [] if getattr(mod, "SELF_AUTHENTICATED", False) else [Depends(require_panel_auth)]
        app.include_router(router, dependencies=deps)
        return True
    return False


def _mount_bridge_router(app: FastAPI) -> bool:
    """Mount bridge HTTP router protected by bridge_token when present."""
    for module_name in (
        "safe_data_daemon.bridge_api",
        "safe_data_daemon.panel_api",
        "safe_data_daemon.bridge_mcp",
    ):
        mod = _import_optional_module(module_name)
        if mod is None:
            continue
        if hasattr(mod, "register_bridge_routes"):
            mod.register_bridge_routes(app, require_bridge_auth=require_bridge_auth)
            return True
        for attr in ("create_bridge_router", "bridge_router", "router"):
            candidate = getattr(mod, attr, None)
            if callable(candidate) and attr == "create_bridge_router":
                candidate = candidate()
            if isinstance(candidate, APIRouter):
                deps = [] if getattr(mod, "SELF_AUTHENTICATED", False) else [Depends(require_bridge_auth)]
                app.include_router(candidate, dependencies=deps)
                return True
    return False


def create_app(
    state: DaemonState,
    *,
    mount_optional_routers: bool = True,
    extra_routers: Sequence[tuple[APIRouter, list[Any]]] = (),
    on_shutdown: Callable[[], None] | None = None,
) -> FastAPI:
    """Build the FastAPI application bound to a DaemonState with split-token auth."""
    rules = state.config.masking_rules
    guard_runner = AstrLinkGuardRunner(
        models_dir=state.config.models_dir,
        disk_cache_path=state.config.vault_cache_dir / "guard_cache.json",
        min_score=rules.guard_min_score,
        floor_score=rules.guard_floor_score,
        idle_unload_seconds=rules.guard_idle_unload_seconds,
    )
    masking_pipeline = MaskingPipeline(
        vault=state.vault,
        guard=guard_runner,
        allowlist=rules.allowlist,
    )
    l2_dedup_cache = L2DedupCache()
    l2_worker = L2ExtractWorker(
        masking_pipeline,
        qllm_backend=state.config.qllm_backends.get_backend(),
        dedup_cache=l2_dedup_cache,
    )

    @asynccontextmanager
    async def _lifespan(application: FastAPI):
        application.state.daemon = state
        try:
            yield
        finally:
            try:
                guard_runner.unload()
            except Exception:
                pass
            if on_shutdown is not None:
                on_shutdown()

    app = FastAPI(
        title="safe-data-daemon",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
    app.state.daemon = state
    app.state.guard_runner = guard_runner
    app.state.masking_pipeline = masking_pipeline
    app.state.l2_dedup_cache = l2_dedup_cache
    app.state.l2_extract_worker = l2_worker
    # One service from the start: it owns the connection table and the lock over connections.local.yaml.
    # Built lazily, first requests arriving together could end up with one each.
    app.state.db_service = DbService(state=state)

    @app.get("/health")
    def health(
        request: Request,
        role: AuthRole = Depends(require_any_auth),
    ) -> dict[str, Any]:
        daemon_state = _get_app_state(request)
        metrics = daemon_state.health_metrics()
        return {
            "status": "ok",
            "pid": os.getpid(),
            "version": __version__,
            "started_at": daemon_state.started_at,
            "role": role,
            **metrics,
        }

    if mount_optional_routers:
        _mount_panel_router(app)
        _mount_bridge_router(app)

    for router, dependencies in extra_routers:
        app.include_router(router, dependencies=dependencies)

    return app


# ---------------------------------------------------------------------------
# Host-Owned Singleton Lifecycle (FileLock + Double-Check + Stale Recovery)
# ---------------------------------------------------------------------------


def discover_running_daemon(
    config: DaemonConfig,
    *,
    role: AuthRole = "panel",
    timeout: float = DEFAULT_HEALTH_PROBE_TIMEOUT_SECONDS,
) -> tuple[RuntimeInfo, dict[str, Any]] | None:
    """Read runtime.json and verify via authenticated GET /health that the daemon is alive."""
    info = read_runtime_info(config.runtime_file)
    if info is None:
        return None
    health = probe_daemon_health(info, role=role, timeout=timeout)
    if health is None:
        return None
    return (info, health)


def _check_existing_under_lock(
    config: DaemonConfig,
    *,
    health_timeout: float = DEFAULT_HEALTH_PROBE_TIMEOUT_SECONDS,
    alive_pid_grace: float = ALIVE_PID_GRACE_SECONDS,
) -> RuntimeInfo | None:
    """Double-check runtime.json inside FileLock with safe stale-lock recovery.

    Returns an existing healthy RuntimeInfo if another daemon is already running.
    Removes stale runtime.json ONLY when its owner PID is verified dead.
    Never steals a lock from a live cold-starting PID.
    """
    existing = read_runtime_info(config.runtime_file)
    if existing is None:
        return None

    if probe_daemon_health(existing, timeout=health_timeout) is not None:
        return existing

    # Health failed: verify whether the recorded PID is still alive before recovering.
    if is_pid_alive(existing.pid):
        deadline = time.monotonic() + alive_pid_grace
        while time.monotonic() < deadline:
            time.sleep(0.15)
            if probe_daemon_health(existing, timeout=min(1.0, health_timeout)) is not None:
                return existing
            if not is_pid_alive(existing.pid):
                break
        if is_pid_alive(existing.pid):
            raise DaemonLockError(
                f"Existing safe-data-daemon (pid={existing.pid}, port={existing.port}) is still alive "
                "but did not pass /health within grace period; refusing to steal live lock."
            )

    logger.info(
        "Recovering stale runtime.json from dead daemon pid=%d (port=%d).",
        existing.pid,
        existing.port,
    )
    remove_runtime_info(config.runtime_file, expected_pid=existing.pid)
    return None


def run_daemon(
    config: DaemonConfig,
    *,
    lock_timeout: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
    log_level: str = "info",
    print_ready_json: bool = False,
) -> RuntimeInfo:
    """Acquire the singleton FileLock, bind 127.0.0.1:<port>, write runtime.json, and serve.

    If a healthy singleton daemon is already running for `config.data_dir`, returns its
    existing RuntimeInfo without disturbing it.
    """
    config.ensure_directories()

    # Fast pre-check before contending on the file lock.
    discovered = discover_running_daemon(config)
    if discovered is not None:
        existing_info, _ = discovered
        logger.info(
            "safe-data-daemon already running at %s (pid=%d).",
            existing_info.base_url,
            existing_info.pid,
        )
        if print_ready_json:
            print(json.dumps({"status": "already_running", **existing_info.to_public_dict()}), flush=True)
        return existing_info

    lock = FileLock(str(config.lock_file))
    try:
        lock.acquire(timeout=lock_timeout)
    except FileLockTimeout as exc:
        # Another process holds the lock; check if it finished starting and became healthy.
        discovered = discover_running_daemon(config)
        if discovered is not None:
            existing_info, _ = discovered
            if print_ready_json:
                print(
                    json.dumps({"status": "already_running", **existing_info.to_public_dict()}),
                    flush=True,
                )
            return existing_info
        raise DaemonLockError(
            f"Timed out acquiring singleton lock '{config.lock_file}' after {lock_timeout}s; "
            "another daemon instance may still be starting."
        ) from exc

    sock: socket.socket | None = None
    runtime_info: RuntimeInfo | None = None
    try:
        # Double-check inside the lock and recover stale runtime.json if owner PID is dead.
        existing = _check_existing_under_lock(config)
        if existing is not None:
            logger.info(
                "safe-data-daemon already running at %s (pid=%d).",
                existing.base_url,
                existing.pid,
            )
            if print_ready_json:
                print(
                    json.dumps({"status": "already_running", **existing.to_public_dict()}),
                    flush=True,
                )
            return existing

        sock = bind_loopback_socket(config.host, config.port)
        actual_port = int(sock.getsockname()[1])
        runtime_info = RuntimeInfo(
            pid=os.getpid(),
            host=config.host,
            port=actual_port,
            bridge_token=generate_token(),
            panel_token=generate_token(),
            started_at=utc_now_iso(),
            version=__version__,
            data_dir=str(config.data_dir),
        )

        def _cleanup_runtime() -> None:
            if runtime_info is not None:
                remove_runtime_info(
                    config.runtime_file,
                    expected_pid=runtime_info.pid,
                    expected_panel_token=runtime_info.panel_token,
                )
            reset_state()

        state = init_state(config=config, runtime_info=runtime_info)
        app = create_app(state, on_shutdown=_cleanup_runtime)
        write_runtime_info(config.runtime_file, runtime_info)

        logger.info(
            "safe-data-daemon listening on %s (pid=%d, data_dir=%s)",
            runtime_info.base_url,
            runtime_info.pid,
            config.data_dir,
        )
        if print_ready_json:
            print(json.dumps({"status": "started", **runtime_info.to_public_dict()}), flush=True)

        uv_config = uvicorn.Config(
            app=app,
            host=config.host,
            port=actual_port,
            log_level=log_level.lower(),
            access_log=False,
        )
        server = uvicorn.Server(uv_config)
        server.run(sockets=[sock])
        return runtime_info
    finally:
        if runtime_info is not None:
            remove_runtime_info(
                config.runtime_file,
                expected_pid=runtime_info.pid,
                expected_panel_token=runtime_info.panel_token,
            )
        reset_state()
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if lock.is_locked:
            lock.release()


def stop_running_daemon(
    config: DaemonConfig,
    *,
    wait_seconds: float = 5.0,
) -> bool:
    """Stop the singleton daemon identified by runtime.json after verifying health and PID."""
    discovered = discover_running_daemon(config)
    if discovered is None:
        existing = read_runtime_info(config.runtime_file)
        if existing is not None and not is_pid_alive(existing.pid):
            remove_runtime_info(config.runtime_file, expected_pid=existing.pid)
        return False

    info, health = discovered
    pid = int(health.get("pid", info.pid))
    if pid != info.pid or pid <= 0:
        return False

    try:
        sig = signal.SIGTERM if hasattr(signal, "SIGTERM") else signal.SIGINT
        os.kill(pid, sig)
    except OSError:
        return False

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            remove_runtime_info(config.runtime_file, expected_pid=pid)
            return True
        current = read_runtime_info(config.runtime_file)
        if (current is None or current.pid != pid) and probe_daemon_health(info, timeout=0.5) is None:
            # Daemon cleanly shut down, closed its socket, and removed runtime.json
            # (process may still be an unreaped zombie in a parent supervisor).
            return True
        time.sleep(0.1)
    if not is_pid_alive(pid):
        remove_runtime_info(config.runtime_file, expected_pid=pid)
        return True
    current = read_runtime_info(config.runtime_file)
    return (current is None or current.pid != pid) and probe_daemon_health(info, timeout=0.5) is None


# ---------------------------------------------------------------------------
# CLI Entrypoint: `safe-data-daemon start | status | stop`
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safe-data-daemon",
        description="Host-owned single-instance safe-data-daemon",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    start_parser = subparsers.add_parser("start", help="Start the singleton daemon")
    start_parser.add_argument("--port", type=int, default=None, help="Loopback port (default: ephemeral)")
    start_parser.add_argument("--data-dir", type=Path, default=None, help="Override OS-native data directory")
    start_parser.add_argument("--log-level", default="info", choices=["debug", "info", "warning", "error"])
    start_parser.add_argument(
        "--allow-wsl-mnt",
        action="store_true",
        default=None,
        help="Allow WSL2 /mnt/<drive> data directory with a warning (not recommended)",
    )
    start_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit single-line JSON readiness status to stdout (never prints tokens)",
    )

    status_parser = subparsers.add_parser("status", help="Probe running daemon health")
    status_parser.add_argument("--data-dir", type=Path, default=None, help="Override OS-native data directory")

    stop_parser = subparsers.add_parser("stop", help="Stop the running singleton daemon")
    stop_parser.add_argument("--data-dir", type=Path, default=None, help="Override OS-native data directory")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    log_level = getattr(args, "log_level", "info")
    logging.basicConfig(
        level=getattr(logging, log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.command == "start":
        cfg = load_config(
            data_dir=args.data_dir,
            port=args.port,
            allow_wsl_mnt=args.allow_wsl_mnt,
            ensure_dirs=True,
        )
        run_daemon(cfg, log_level=log_level, print_ready_json=bool(args.json))
        return 0

    if args.command == "status":
        cfg = load_config(data_dir=args.data_dir, ensure_dirs=False)
        discovered = discover_running_daemon(cfg)
        if discovered is None:
            print(json.dumps({"running": False, "data_dir": str(cfg.data_dir)}))
            return 1
        info, health = discovered
        print(json.dumps({"running": True, **info.to_public_dict(), "health": health}))
        return 0

    if args.command == "stop":
        cfg = load_config(data_dir=args.data_dir, ensure_dirs=False)
        stopped = stop_running_daemon(cfg)
        print(json.dumps({"stopped": stopped, "data_dir": str(cfg.data_dir)}))
        return 0 if stopped else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
