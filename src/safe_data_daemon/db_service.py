"""Multi-dialect DB service: read-only queries, masked sampling, streaming .xlsx export, and atomic staging commit."""

from __future__ import annotations

import base64
import datetime
import decimal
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
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

import sqlglot
import yaml
from pydantic import ValidationError
from sqlglot import exp as sql_exp

from .audit_store import (
    AuditDetectionEntry,
    AuditRecord,
    AuditStore,
    FlowStep,
    PlaceholderVault,
    RevealResult,
)
from .config import (
    ConfigValidationError,
    ConnectionDsnExpansionError,
    ConnectionFormRequest,
    ConnectionsConfig,
    ConnectionTestRequest,
    ConnectionUpsertRequest,
    DaemonConfig,
    DatabaseConnectionConfig,
    MaskingRulesConfig,
    PANEL_SECRET_ENV_PREFIX,
    _ENV_PLACEHOLDER_RE,
    _URL_DSN_RE,
    expand_connections_env,
    expand_dsn_env_vars,
    load_connections_config,
    write_connections_config,
)
from .engine.duckdb_runner import compute_staging_hash, match_strong_identifier_header
from .masking.amount_rules import scan_static_and_amount_rules
from .state import BrowseViewRecord, DaemonState, ExportRecord

logger = logging.getLogger(__name__)

MAX_MASKED_QUERY_ROWS = 30
DEFAULT_BROWSE_MAX_ROWS = 500
HARD_BROWSE_MAX_ROWS = 5000
EXPORT_FETCH_BATCH_SIZE = 500
IDEMPOTENCY_TABLE = "_safe_data_commits"
CONNECTION_TEST_TIMEOUT_SECONDS = 8
CONNECTION_TEST_ERROR_MAX_CHARS = 300

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Match PostgreSQL scan.l dollar-quote tag grammar: ASCII ident chars plus any non-ASCII char (including combining marks).
_DOLLAR_TAG_RE = re.compile(r"\$(?:(?:[A-Za-z_]|[^\x00-\x7f])(?:[A-Za-z0-9_]|[^\x00-\x7f])*)?\$")
_RE_NUMERIC_CN_PHONE = re.compile(r"^1[3-9]\d{9}$")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _lex_sql_spans(
    sql: str,
    *,
    allow_plain_backslash_escape: bool = True,
    double_quote_is_string: bool = False,
) -> list[tuple[str, int, int]]:
    """Single source-of-truth state-machine SQL lexer yielding (kind, start, end) spans.

    Kinds: COMMENT, STRING, QIDENT, SEMI, WORD, NUMBER, SYM.
    Rejects MySQL conditional execution comments (/*! ... */) and unterminated literals.
    """
    spans: list[tuple[str, int, int]] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            end = n if nl == -1 else nl
            spans.append(("COMMENT", i, end))
            i = n if nl == -1 else nl + 1
            continue
        if ch == "#":
            nl = sql.find("\n", i + 1)
            end = n if nl == -1 else nl
            spans.append(("COMMENT", i, end))
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] == "!":
                raise SqlValidationError("Conditional SQL comments (/*! ... */) are not allowed")
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if sql[j] == "/" and j + 1 < n and sql[j + 1] == "*":
                    depth += 1
                    j += 2
                elif sql[j] == "*" and j + 1 < n and sql[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth != 0:
                raise SqlValidationError("Unterminated block comment in SQL")
            spans.append(("COMMENT", i, j))
            i = j
            continue
        # Handle string prefixes like E'...', N'...', X'...', B'...', U&'...' as part of STRING span
        prefix_len = 0
        is_escape_prefix = False
        if ch in ("E", "e", "N", "n", "X", "x", "B", "b") and i + 1 < n and sql[i + 1] == "'":
            prefix_len = 1
            is_escape_prefix = ch in ("E", "e")
        elif ch in ("U", "u") and i + 2 < n and sql[i + 1] == "&" and sql[i + 2] == "'":
            prefix_len = 2
        if ch == "'" or prefix_len > 0:
            use_backslash = allow_plain_backslash_escape or is_escape_prefix
            j = i + prefix_len + 1
            while j < n:
                if use_backslash and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                raise SqlValidationError("Unterminated string literal in SQL")
            spans.append(("STRING", i, j))
            i = j
            continue
        if ch in ('"', "`"):
            quote = ch
            is_mysql_dq_string = quote == '"' and double_quote_is_string
            j = i + 1
            while j < n:
                if is_mysql_dq_string and allow_plain_backslash_escape and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == quote:
                    if j + 1 < n and sql[j + 1] == quote:
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                raise SqlValidationError(
                    "Unterminated string literal in SQL"
                    if is_mysql_dq_string
                    else "Unterminated quoted identifier in SQL"
                )
            spans.append(("STRING" if is_mysql_dq_string else "QIDENT", i, j))
            i = j
            continue
        if ch == "$":
            m = _DOLLAR_TAG_RE.match(sql, i)
            if m:
                tag = m.group(0)
                end = sql.find(tag, m.end())
                if end == -1:
                    raise SqlValidationError("Unterminated dollar-quoted string in SQL")
                spans.append(("STRING", i, end + len(tag)))
                i = end + len(tag)
                continue
        if ch == ";":
            spans.append(("SEMI", i, i + 1))
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            spans.append(("WORD", i, j))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "."):
                j += 1
            spans.append(("NUMBER", i, j))
            i = j
            continue
        spans.append(("SYM", i, i + 1))
        i += 1
    return spans


def sanitize_sql_for_audit(
    sql: str,
    *,
    dialect: str | None = None,
    redact_double_quotes: bool = True,
) -> str:
    """Redact all SQL string literals, comments, and long numeric/hex literals via the state-machine SQL lexer.

    Shares the exact lexer grammar with validate_readonly_sql and fails closed on unlexable input.
    """
    if not isinstance(sql, str) or not sql:
        return ""
    dialect_low = (dialect or "").strip().lower()
    allow_plain_backslash = dialect_low not in {"postgres", "postgresql", "sqlite"}
    # Both MySQL (default SQL mode) and SQLite (default DQS_DML) accept double-quoted string literals.
    double_quote_is_string = redact_double_quotes and dialect_low in {"mysql", "sqlite"}
    try:
        spans = _lex_sql_spans(
            sql,
            allow_plain_backslash_escape=allow_plain_backslash,
            double_quote_is_string=double_quote_is_string,
        )
    except SqlValidationError:
        return "<redacted invalid SQL>"

    out: list[str] = []
    cursor = 0
    for kind, start, end in spans:
        if start > cursor:
            out.append(sql[cursor:start])
        raw = sql[start:end]
        if kind == "COMMENT":
            out.append(" ")
        elif kind == "STRING":
            out.append("'?'")
        elif kind == "NUMBER":
            digits_only = "".join(c for c in raw if c.isdigit())
            if len(digits_only) >= 6 or raw.lower().startswith("0x"):
                out.append("?")
            else:
                out.append(raw)
        else:
            out.append(raw)
        cursor = end
    if cursor < len(sql):
        out.append(sql[cursor:])
    return "".join(out)


_RE_AUDIT_COL_NEEDS_SANITIZE = re.compile(r"['\"$]|--|/\*|\d{6,}|0[xX][0-9a-fA-F]+")


def _sanitize_audit_column_name(col: str, *, dialect: str | None = None) -> str:
    """Sanitize driver-synthesized column names that may contain unaliased SQL literals (e.g. SQLite SELECT '139...')."""
    if not col or not _RE_AUDIT_COL_NEEDS_SANITIZE.search(col):
        return col
    return sanitize_sql_for_audit(col, dialect=dialect)


def _sanitize_audit_columns(columns: Sequence[str], *, dialect: str | None = None) -> list[str]:
    return [_sanitize_audit_column_name(str(c), dialect=dialect) for c in columns]


def _sanitize_output_columns(
    columns: Sequence[str],
    *,
    dialect: str | None = None,
    known_base_columns: Iterable[str] = (),
) -> list[str]:
    """Redact literals and static PII/IDENTIFIER values from engine-generated column names while keeping real headers."""
    known_lower = {str(c).lower() for c in known_base_columns if c}
    sanitized_list: list[str] = []
    for raw_col in columns:
        col_s = str(raw_col)
        if col_s.lower() in known_lower:
            sanitized_list.append(col_s)
            continue
        cleaned = _sanitize_audit_column_name(col_s, dialect=dialect)
        hits = scan_static_and_amount_rules(cleaned)
        guarded_hits = [
            h
            for h in hits
            if h.kind in {
                "SECRET",
                "API_KEY",
                "TOKEN",
                "PASSWORD",
                "PRIVATE_KEY",
                "ID_CARD",
                "IDENTIFIER",
                "PHONE",
                "BANK_CARD",
                "EMAIL",
            }
        ]
        if guarded_hits:
            guarded_hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
            parts: list[str] = []
            pos = 0
            for h in guarded_hits:
                if h.start < pos:
                    continue
                parts.append(cleaned[pos : h.start])
                parts.append("?")
                pos = h.end
            parts.append(cleaned[pos:])
            cleaned = "".join(parts)
        sanitized_list.append(cleaned)
    return sanitized_list


def _collect_known_base_columns(base_table_schemas: Mapping[str, Sequence[str]]) -> set[str]:
    known: set[str] = set()
    for cols in base_table_schemas.values():
        for col in cols:
            if col:
                known.add(str(col))
    return known


_RE_DB_ERR_SQ = re.compile(r"'(?:''|[^'])*'")
_RE_DB_ERR_DQ = re.compile(r'"(?:""|[^"])*"')
_RE_DB_ERR_NUM = re.compile(r"\b(?:0[xX][0-9a-fA-F]{4,}|\d{6,})\b")


def _sanitize_db_error(exc: Exception) -> str:
    msg = _RE_DB_ERR_SQ.sub("'<redacted>'", str(exc))
    msg = _RE_DB_ERR_DQ.sub('"<redacted>"', msg)
    return _RE_DB_ERR_NUM.sub("<redacted>", msg)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_SENSITIVITY_PRIORITY: dict[str, int] = {
    "SECRET": 100,
    "PRIVATE_KEY": 100,
    "API_KEY": 100,
    "TOKEN": 100,
    "PASSWORD": 100,
    "ID_CARD": 90,
    "IDENTIFIER": 80,
    "BANK_CARD": 70,
    "ACCOUNT": 70,
    "PHONE": 60,
    "EMAIL": 50,
    "PERSON": 40,
    "ORG": 30,
    "ORG_ALIAS": 30,
    "ADDRESS": 20,
    "AMOUNT": 15,
    "SENSITIVE": 12,
    "REMARK": 5,
}

_PREDICATE_GUARDED_KINDS: frozenset[str] = frozenset(
    {
        "SECRET",
        "PRIVATE_KEY",
        "API_KEY",
        "TOKEN",
        "PASSWORD",
        "ID_CARD",
        "IDENTIFIER",
        "ORG",
        "ORG_ALIAS",
        "PERSON",
        "PHONE",
        "ADDRESS",
        "BANK_CARD",
        "ACCOUNT",
        "EMAIL",
        "SENSITIVE",
    }
)

_SENSITIVE_PREDICATE_ERROR_MSG = (
    "Sensitive column predicate rejected: literal comparisons, pattern matching (LIKE/ILIKE/GLOB/REGEXP), "
    "and substring probes on sensitive columns are not permitted in masked queries; use column-to-column "
    "comparisons or IS NULL / IS NOT NULL instead."
)


def _strategy_priority(strat: Mapping[str, Any] | None) -> int:
    if not isinstance(strat, Mapping) or strat.get("skip"):
        return -1
    if strat.get("fail_closed"):
        return 18
    kind = str(strat.get("kind") or "SENSITIVE").upper()
    return _SENSITIVITY_PRIORITY.get(kind, 12)


def _merge_strategies(
    a: dict[str, Any] | None,
    b: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if a is None:
        return b
    if b is None:
        return a
    a_skip = bool(a.get("skip"))
    b_skip = bool(b.get("skip"))
    if a_skip and b_skip:
        return a
    if a_skip:
        return b
    if b_skip:
        return a
    return a if _strategy_priority(a) >= _strategy_priority(b) else b


@dataclass(frozen=True, slots=True)
class _ColumnSlot:
    name: str | None
    strategy: dict[str, Any] | None = None
    is_pure_count: bool = False
    source_cols: tuple[tuple[str, str], ...] = ()
    is_literal_only: bool = False
    is_unresolved: bool = False
    is_explicitly_allowed: bool = False
    is_normalized_col: bool = False


@dataclass
class _RelationScope:
    columns: list[tuple[str | None, dict[str, Any] | None]]
    by_name: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    slots: list[_ColumnSlot] = field(default_factory=list)
    slot_by_name: dict[str, _ColumnSlot] = field(default_factory=dict)
    unresolved: bool = False

    def __post_init__(self) -> None:
        if not self.slots and self.columns:
            self.slots = [
                _ColumnSlot(
                    name=col_name,
                    strategy=strat,
                    is_pure_count=bool(isinstance(strat, dict) and strat.get("skip")),
                )
                for col_name, strat in self.columns
            ]
        elif self.slots and not self.columns:
            self.columns = [(s.name, s.strategy) for s in self.slots]

        if not self.by_name:
            for col_name, strat in self.columns:
                if col_name:
                    key = col_name.lower()
                    if key in self.by_name:
                        self.by_name[key] = _merge_strategies(self.by_name[key], strat)
                    else:
                        self.by_name[key] = strat

        if not self.slot_by_name:
            for slot in self.slots:
                if not slot.name:
                    continue
                key = slot.name.lower()
                if key in self.slot_by_name:
                    prev = self.slot_by_name[key]
                    merged_strat = _merge_strategies(prev.strategy, slot.strategy)
                    self.slot_by_name[key] = _ColumnSlot(
                        name=slot.name,
                        strategy=merged_strat,
                        is_pure_count=prev.is_pure_count and slot.is_pure_count,
                        source_cols=tuple(dict.fromkeys(prev.source_cols + slot.source_cols)),
                        is_literal_only=prev.is_literal_only and slot.is_literal_only,
                        is_unresolved=prev.is_unresolved or slot.is_unresolved,
                        is_explicitly_allowed=(
                            prev.is_explicitly_allowed
                            and slot.is_explicitly_allowed
                            and merged_strat is None
                        ),
                        is_normalized_col=prev.is_normalized_col and slot.is_normalized_col,
                    )
                else:
                    self.slot_by_name[key] = slot


def _is_masking_strategy(strat: dict[str, Any] | None) -> bool:
    return isinstance(strat, dict) and not strat.get("skip") and bool(strat.get("kind"))


def _strategy_for_base_column(
    col_name: str,
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    *,
    source_table: str | None = None,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    allow_column_fn: Callable[[str | None, str], bool] | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    """Resolve base column masking strategy and explicit source-bound allow flag."""
    if source_table and allow_column_fn is not None:
        if allow_column_fn(source_table, col_name):
            return None, True

    if source_table and table_col_strategies:
        tbl_map = table_col_strategies.get(source_table.lower())
        if isinstance(tbl_map, Mapping):
            tbl_strat = tbl_map.get(col_name.lower())
            if isinstance(tbl_strat, Mapping) and tbl_strat.get("kind"):
                kind = str(tbl_strat.get("kind")).upper()
                return (
                    {
                        "kind": kind,
                        "strategy": str(
                            tbl_strat.get("strategy")
                            or ("range" if kind == "AMOUNT" else ("remark" if kind == "REMARK" else "pseudonym"))
                        ),
                        "detector": str(tbl_strat.get("detector") or f"dataset_column:{kind}"),
                    },
                    False,
                )

    conf = configured_cols_lower.get(col_name.lower())
    if isinstance(conf, Mapping):
        kind = str(conf.get("kind") or "SENSITIVE").upper()
        return (
            {
                "kind": kind,
                "strategy": str(conf.get("strategy") or "pseudonym"),
                "detector": f"sql_alias:{kind}",
            },
            False,
        )
    auto_kind = detect_sensitive_column_kind(col_name)
    if auto_kind is not None:
        return (
            {
                "kind": auto_kind,
                "strategy": "range" if auto_kind == "AMOUNT" else "pseudonym",
                "detector": f"sql_alias:{auto_kind}",
            },
            False,
        )
    return None, False


def _unwrap_parens(node: sql_exp.Expression | None) -> sql_exp.Expression | None:
    curr = node
    while isinstance(curr, (sql_exp.Paren, sql_exp.Alias)):
        curr = curr.this
    return curr


def _is_zero_one_or_null(node: sql_exp.Expression | None) -> bool:
    val = _unwrap_parens(node)
    if val is None or isinstance(val, sql_exp.Null):
        return True
    if isinstance(val, sql_exp.Literal) and not val.is_string:
        return str(val.this) in {"0", "1"}
    return False


def _is_distinct_agg(node: sql_exp.Expression) -> bool:
    if node.args.get("distinct"):
        return True
    return isinstance(getattr(node, "this", None), sql_exp.Distinct)


def _is_simple_count_target(node: sql_exp.Expression | None) -> bool:
    inner = _unwrap_parens(node)
    if inner is None:
        return False
    return isinstance(inner, (sql_exp.Star, sql_exp.Column, sql_exp.Literal))


def _is_pure_count_expr(node: sql_exp.Expression | None) -> bool:
    """Allow strictly COUNT(*), non-DISTINCT COUNT(col), and 0/1/NULL SUM(CASE WHEN ...)."""
    curr = _unwrap_parens(node)
    if curr is None:
        return False
    if isinstance(curr, sql_exp.Filter):
        curr = _unwrap_parens(curr.this)
        if curr is None:
            return False
    if isinstance(curr, sql_exp.Count):
        if _is_distinct_agg(curr):
            return False
        return _is_simple_count_target(curr.this)
    if isinstance(curr, sql_exp.Sum):
        if _is_distinct_agg(curr):
            return False
        case_node = _unwrap_parens(curr.this)
        if not isinstance(case_node, sql_exp.Case):
            return False
        ifs = case_node.args.get("ifs") or []
        if not ifs:
            return False
        for branch in ifs:
            if not isinstance(branch, sql_exp.If):
                return False
            if not _is_zero_one_or_null(branch.args.get("true")):
                return False
        return _is_zero_one_or_null(case_node.args.get("default"))
    if isinstance(curr, sql_exp.Coalesce):
        if not _is_pure_count_expr(curr.this):
            return False
        extras = list(curr.expressions or [])
        return bool(extras) and all(_is_zero_one_or_null(e) for e in extras)
    if isinstance(curr, sql_exp.Cast):
        to_type = curr.args.get("to")
        type_str = str(getattr(to_type, "this", "") or "").upper()
        if any(tok in type_str for tok in ("CHAR", "TEXT", "STR", "VAR")):
            return False
        return _is_pure_count_expr(curr.this)
    return False


def _resolve_column_in_scopes(
    col_node: sql_exp.Column,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
) -> tuple[_ColumnSlot | None, bool]:
    tbl = (col_node.table or "").lower()
    clow = (col_node.name or "").lower()
    if tbl:
        src = local_sources.get(tbl) or outer_named_sources.get(tbl)
        if src is None or src.unresolved:
            return None, False
        slot = src.slot_by_name.get(clow)
        if slot is None:
            return None, False
        return slot, True

    matched_slots: list[_ColumnSlot] = []
    for src_scope in ordered_sources:
        if clow in src_scope.slot_by_name:
            if src_scope.unresolved:
                return None, False
            matched_slots.append(src_scope.slot_by_name[clow])
    if not matched_slots:
        for src_scope in outer_sources:
            if clow in src_scope.slot_by_name:
                if src_scope.unresolved:
                    return None, False
                matched_slots.append(src_scope.slot_by_name[clow])
    if not matched_slots:
        return None, False
    if len(matched_slots) == 1:
        return matched_slots[0], True
    merged_strat: dict[str, Any] | None = None
    merged_sources: list[tuple[str, str]] = []
    all_allowed = True
    all_norm = True
    any_unresolved = False
    for s in matched_slots:
        merged_strat = _merge_strategies(merged_strat, s.strategy)
        merged_sources.extend(s.source_cols)
        all_allowed = all_allowed and s.is_explicitly_allowed
        all_norm = all_norm and s.is_normalized_col
        any_unresolved = any_unresolved or s.is_unresolved
    return (
        _ColumnSlot(
            name=col_node.name,
            strategy=merged_strat,
            source_cols=tuple(dict.fromkeys(merged_sources)),
            is_unresolved=any_unresolved,
            is_explicitly_allowed=all_allowed and merged_strat is None and not any_unresolved,
            is_normalized_col=all_norm,
        ),
        True,
    )


def _is_normalized_column_expr(
    expr: sql_exp.Expression | None,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
) -> bool:
    """Return True iff expr is a resolved non-literal column optionally wrapped in TRIM/UPPER/LOWER/COALESCE(..., '')/NULLIF(..., '')."""
    curr = _unwrap_parens(expr)
    if curr is None:
        return False
    if isinstance(curr, sql_exp.Column):
        slot, found = _resolve_column_in_scopes(
            curr,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
        )
        return (
            found
            and slot is not None
            and not slot.is_unresolved
            and not slot.is_literal_only
            and slot.is_normalized_col
            and bool(slot.source_cols)
        )
    if isinstance(curr, (sql_exp.Upper, sql_exp.Lower)):
        return _is_normalized_column_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
        )
    if isinstance(curr, sql_exp.Trim):
        trim_chars = curr.args.get("expression")
        if trim_chars is not None:
            if not (isinstance(trim_chars, sql_exp.Literal) and trim_chars.is_string and str(trim_chars.this).strip() == ""):
                return False
        return _is_normalized_column_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
        )
    if isinstance(curr, sql_exp.Coalesce):
        extras = list(curr.expressions or [])
        if len(extras) != 1:
            return False
        fb = _unwrap_parens(extras[0])
        if not (isinstance(fb, sql_exp.Null) or (isinstance(fb, sql_exp.Literal) and fb.is_string and fb.this == "")):
            return False
        return _is_normalized_column_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
        )
    if isinstance(curr, sql_exp.Nullif):
        fb = _unwrap_parens(curr.args.get("expression"))
        if not (isinstance(fb, sql_exp.Null) or (isinstance(fb, sql_exp.Literal) and fb.is_string and fb.this == "")):
            return False
        return _is_normalized_column_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
        )
    return False


def _expr_touches_guarded_sensitive(
    expr: sql_exp.Expression | None,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    allow_column_fn: Callable[[str | None, str], bool] | None,
    dialect: str,
) -> bool:
    if expr is None:
        return False
    stack: list[sql_exp.Expression] = [expr]
    while stack:
        curr = stack.pop()
        if isinstance(curr, (sql_exp.Subquery, sql_exp.Select, sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
            sub_node = curr.this if isinstance(curr, sql_exp.Subquery) else curr
            sub_scope = _analyze_sql_ast(
                sub_node,
                outer_ctes,
                configured_cols_lower,
                base_table_schemas,
                dialect,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                outer_sources=list(ordered_sources) + list(outer_sources),
                outer_named_sources={**outer_named_sources, **local_sources},
                validate_predicates=False,
            )
            if sub_scope.unresolved:
                return True
            for sub_slot in sub_scope.slots:
                if sub_slot.is_unresolved:
                    return True
                if _is_masking_strategy(sub_slot.strategy):
                    kind = str(sub_slot.strategy.get("kind") or "").upper()  # type: ignore[union-attr]
                    if kind in _PREDICATE_GUARDED_KINDS:
                        return True
            continue
        if isinstance(curr, sql_exp.Column):
            slot, found = _resolve_column_in_scopes(
                curr,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
            )
            if not found or slot is None or slot.is_unresolved:
                return True
            if _is_masking_strategy(slot.strategy):
                kind = str(slot.strategy.get("kind") or "").upper()  # type: ignore[union-attr]
                if kind in _PREDICATE_GUARDED_KINDS:
                    return True
            continue
        for child in curr.iter_expressions():
            stack.append(child)
    return False


_PREDICATE_ANONYMOUS_FUNCS = frozenset(
    {
        "regexp_matches",
        "regexp_like",
        "regexp_full_match",
        "regexp_ilike",
        "starts_with",
        "ends_with",
        "contains",
        "like",
        "ilike",
        "similar_to",
    }
)

_VALUE_PREDICATE_NODES = (
    sql_exp.EQ,
    sql_exp.NEQ,
    sql_exp.NullSafeEQ,
    sql_exp.NullSafeNEQ,
    sql_exp.LT,
    sql_exp.LTE,
    sql_exp.GT,
    sql_exp.GTE,
    sql_exp.Between,
    sql_exp.In,
    sql_exp.Like,
    sql_exp.ILike,
    sql_exp.Glob,
    sql_exp.RegexpLike,
    sql_exp.RegexpILike,
    sql_exp.RegexpFullMatch,
    sql_exp.SimilarTo,
    sql_exp.Any,
    sql_exp.All,
    sql_exp.StartsWith,
    sql_exp.EndsWith,
    sql_exp.Contains,
)


def _validate_nested_predicates_in_expr(
    expr: sql_exp.Expression | None,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    allow_column_fn: Callable[[str | None, str], bool] | None,
    dialect: str,
) -> None:
    """Validate CASE WHEN / IF / FILTER / comparison predicates embedded inside non-WHERE expressions."""
    if expr is None:
        return
    stack: list[sql_exp.Expression] = [expr]
    while stack:
        curr = stack.pop()
        if isinstance(curr, (sql_exp.Subquery, sql_exp.Select, sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
            # Nested Select/Subquery predicates are validated by _analyze_sql_ast(..., validate_predicates=True).
            continue
        if isinstance(curr, sql_exp.Case):
            case_subject = curr.this
            for branch in curr.args.get("ifs") or []:
                if not isinstance(branch, sql_exp.If):
                    continue
                if case_subject is not None:
                    syn_eq = sql_exp.EQ(this=case_subject, expression=branch.this)
                    _validate_predicate_expr(
                        syn_eq,
                        local_sources=local_sources,
                        ordered_sources=ordered_sources,
                        outer_sources=outer_sources,
                        outer_named_sources=outer_named_sources,
                        outer_ctes=outer_ctes,
                        configured_cols_lower=configured_cols_lower,
                        base_table_schemas=base_table_schemas,
                        table_col_strategies=table_col_strategies,
                        allow_column_fn=allow_column_fn,
                        dialect=dialect,
                    )
                else:
                    _validate_predicate_expr(
                        branch.this,
                        local_sources=local_sources,
                        ordered_sources=ordered_sources,
                        outer_sources=outer_sources,
                        outer_named_sources=outer_named_sources,
                        outer_ctes=outer_ctes,
                        configured_cols_lower=configured_cols_lower,
                        base_table_schemas=base_table_schemas,
                        table_col_strategies=table_col_strategies,
                        allow_column_fn=allow_column_fn,
                        dialect=dialect,
                    )
                _validate_nested_predicates_in_expr(
                    branch.args.get("true"),
                    local_sources=local_sources,
                    ordered_sources=ordered_sources,
                    outer_sources=outer_sources,
                    outer_named_sources=outer_named_sources,
                    outer_ctes=outer_ctes,
                    configured_cols_lower=configured_cols_lower,
                    base_table_schemas=base_table_schemas,
                    table_col_strategies=table_col_strategies,
                    allow_column_fn=allow_column_fn,
                    dialect=dialect,
                )
            _validate_nested_predicates_in_expr(
                curr.args.get("default"),
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            continue
        if isinstance(curr, sql_exp.If):
            _validate_predicate_expr(
                curr.this,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            _validate_nested_predicates_in_expr(
                curr.args.get("true"),
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            _validate_nested_predicates_in_expr(
                curr.args.get("false"),
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            continue
        if isinstance(curr, sql_exp.Filter):
            where_node = curr.args.get("expression")
            if isinstance(where_node, sql_exp.Where):
                _validate_predicate_expr(
                    where_node.this,
                    local_sources=local_sources,
                    ordered_sources=ordered_sources,
                    outer_sources=outer_sources,
                    outer_named_sources=outer_named_sources,
                    outer_ctes=outer_ctes,
                    configured_cols_lower=configured_cols_lower,
                    base_table_schemas=base_table_schemas,
                    table_col_strategies=table_col_strategies,
                    allow_column_fn=allow_column_fn,
                    dialect=dialect,
                )
            _validate_nested_predicates_in_expr(
                curr.this,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            continue
        if isinstance(curr, _VALUE_PREDICATE_NODES) or (
            isinstance(curr, sql_exp.Anonymous)
            and str(curr.name or "").strip().lower() in _PREDICATE_ANONYMOUS_FUNCS
        ):
            _validate_predicate_expr(
                curr,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            continue
        for child in curr.iter_expressions():
            stack.append(child)


def _validate_predicate_expr(
    cond: sql_exp.Expression | None,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    allow_column_fn: Callable[[str | None, str], bool] | None,
    dialect: str,
) -> None:
    if cond is None:
        return
    curr = cond
    while isinstance(curr, sql_exp.Paren):
        curr = curr.this
    if curr is None:
        return

    if isinstance(curr, (sql_exp.And, sql_exp.Or, sql_exp.Xor)):
        _validate_predicate_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        _validate_predicate_expr(
            curr.expression,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        return

    if isinstance(curr, sql_exp.Not):
        _validate_predicate_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        return

    if isinstance(curr, sql_exp.Is):
        rhs = _unwrap_parens(curr.expression)
        if isinstance(rhs, sql_exp.Null):
            if _expr_touches_guarded_sensitive(
                curr.this,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            ):
                if not _is_normalized_column_expr(
                    curr.this,
                    local_sources=local_sources,
                    ordered_sources=ordered_sources,
                    outer_sources=outer_sources,
                    outer_named_sources=outer_named_sources,
                ):
                    raise SqlValidationError(_SENSITIVE_PREDICATE_ERROR_MSG)
            return
        if isinstance(rhs, sql_exp.Boolean):
            _validate_predicate_expr(
                curr.this,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                outer_ctes=outer_ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
            return

    if isinstance(curr, (sql_exp.EQ, sql_exp.NEQ, sql_exp.NullSafeEQ, sql_exp.NullSafeNEQ)):
        touches_lhs = _expr_touches_guarded_sensitive(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        touches_rhs = _expr_touches_guarded_sensitive(
            curr.expression,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        if touches_lhs or touches_rhs:
            lhs_ok = _is_normalized_column_expr(
                curr.this,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
            )
            rhs_ok = _is_normalized_column_expr(
                curr.expression,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
            )
            if not (lhs_ok and rhs_ok):
                raise SqlValidationError(_SENSITIVE_PREDICATE_ERROR_MSG)
            return
        _validate_nested_predicates_in_expr(
            curr.this,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        _validate_nested_predicates_in_expr(
            curr.expression,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            outer_ctes=outer_ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
        )
        return

    if _expr_touches_guarded_sensitive(
        curr,
        local_sources=local_sources,
        ordered_sources=ordered_sources,
        outer_sources=outer_sources,
        outer_named_sources=outer_named_sources,
        outer_ctes=outer_ctes,
        configured_cols_lower=configured_cols_lower,
        base_table_schemas=base_table_schemas,
        table_col_strategies=table_col_strategies,
        allow_column_fn=allow_column_fn,
        dialect=dialect,
    ):
        raise SqlValidationError(_SENSITIVE_PREDICATE_ERROR_MSG)

    _validate_nested_predicates_in_expr(
        curr,
        local_sources=local_sources,
        ordered_sources=ordered_sources,
        outer_sources=outer_sources,
        outer_named_sources=outer_named_sources,
        outer_ctes=outer_ctes,
        configured_cols_lower=configured_cols_lower,
        base_table_schemas=base_table_schemas,
        table_col_strategies=table_col_strategies,
        allow_column_fn=allow_column_fn,
        dialect=dialect,
    )


def _eval_expr_slot(
    expr_node: sql_exp.Expression,
    out_name: str | None,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    star_slots: Sequence[_ColumnSlot],
    outer_sources: Sequence[_RelationScope],
    outer_named_sources: Mapping[str, _RelationScope],
    has_base_tables: bool,
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    allow_column_fn: Callable[[str | None, str], bool] | None,
    dialect: str,
    validate_predicates: bool,
) -> _ColumnSlot:
    if _is_pure_count_expr(expr_node):
        return _ColumnSlot(
            name=out_name,
            strategy={"skip": True},
            is_pure_count=True,
        )

    merged_strat: dict[str, Any] | None = None
    collected_sources: list[tuple[str, str]] = []
    saw_column_or_subquery = False
    unresolved = False
    all_explicitly_allowed = True

    is_norm_col = _is_normalized_column_expr(
        expr_node,
        local_sources=local_sources,
        ordered_sources=ordered_sources,
        outer_sources=outer_sources,
        outer_named_sources=outer_named_sources,
    )

    stack: list[sql_exp.Expression] = [expr_node]
    while stack:
        curr = stack.pop()
        if isinstance(curr, sql_exp.Star):
            saw_column_or_subquery = True
            if not star_slots:
                unresolved = True
            for s_slot in star_slots:
                merged_strat = _merge_strategies(merged_strat, s_slot.strategy)
                collected_sources.extend(s_slot.source_cols)
                all_explicitly_allowed = all_explicitly_allowed and s_slot.is_explicitly_allowed
                if s_slot.is_unresolved:
                    unresolved = True
            continue
        if isinstance(curr, (sql_exp.Subquery, sql_exp.Select, sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
            saw_column_or_subquery = True
            sub_node = curr.this if isinstance(curr, sql_exp.Subquery) else curr
            sub_scope = _analyze_sql_ast(
                sub_node,
                outer_ctes,
                configured_cols_lower,
                base_table_schemas,
                dialect,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                outer_sources=list(ordered_sources) + list(outer_sources),
                outer_named_sources={**outer_named_sources, **local_sources},
                validate_predicates=validate_predicates,
            )
            if sub_scope.unresolved or len(sub_scope.slots) != 1:
                unresolved = True
            for sub_slot in sub_scope.slots:
                merged_strat = _merge_strategies(merged_strat, sub_slot.strategy)
                collected_sources.extend(sub_slot.source_cols)
                all_explicitly_allowed = all_explicitly_allowed and sub_slot.is_explicitly_allowed
                if sub_slot.is_unresolved:
                    unresolved = True
            continue
        if isinstance(curr, sql_exp.Column):
            saw_column_or_subquery = True
            cname = curr.name
            slot, found = _resolve_column_in_scopes(
                curr,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
            )
            if found and slot is not None:
                slot_kind = str((slot.strategy or {}).get("kind") or "SENSITIVE").upper()
                st = (
                    {**slot.strategy, "detector": slot.strategy.get("detector") or f"sql_cte_alias:{slot_kind}"}
                    if _is_masking_strategy(slot.strategy)
                    else slot.strategy
                )
                merged_strat = _merge_strategies(merged_strat, st)
                collected_sources.extend(slot.source_cols)
                all_explicitly_allowed = all_explicitly_allowed and slot.is_explicitly_allowed
                if slot.is_unresolved:
                    unresolved = True
            else:
                unresolved = True
                all_explicitly_allowed = False
                fallback_st, _ = _strategy_for_base_column(cname, configured_cols_lower)
                merged_strat = _merge_strategies(merged_strat, fallback_st)
            continue
        for child in curr.iter_expressions():
            stack.append(child)

    if not saw_column_or_subquery:
        return _ColumnSlot(
            name=out_name,
            strategy=None,
            is_literal_only=True,
            is_unresolved=False,
            is_explicitly_allowed=False,
            is_normalized_col=False,
        )

    if unresolved:
        merged_strat = _merge_strategies(
            merged_strat,
            {
                "kind": "SENSITIVE",
                "strategy": "pseudonym",
                "detector": "fail_closed:unresolved_source",
                "fail_closed": True,
            },
        )
        all_explicitly_allowed = False

    return _ColumnSlot(
        name=out_name,
        strategy=merged_strat,
        is_pure_count=False,
        source_cols=tuple(dict.fromkeys(collected_sources)),
        is_literal_only=False,
        is_unresolved=unresolved,
        is_explicitly_allowed=all_explicitly_allowed and merged_strat is None and not unresolved and bool(collected_sources),
        is_normalized_col=is_norm_col and not unresolved,
    )


def _expr_strategy(
    expr_node: sql_exp.Expression,
    *,
    local_sources: Mapping[str, _RelationScope],
    ordered_sources: Sequence[_RelationScope],
    has_base_tables: bool,
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    dialect: str,
) -> dict[str, Any] | None:
    return _eval_expr_slot(
        expr_node,
        None,
        local_sources=local_sources,
        ordered_sources=ordered_sources,
        star_slots=(),
        outer_sources=(),
        outer_named_sources={},
        has_base_tables=has_base_tables,
        outer_ctes=outer_ctes,
        configured_cols_lower=configured_cols_lower,
        base_table_schemas=base_table_schemas,
        table_col_strategies=None,
        allow_column_fn=None,
        dialect=dialect,
        validate_predicates=False,
    ).strategy


def _analyze_sql_ast(
    node: sql_exp.Expression | None,
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    dialect: str = "postgres",
    *,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    allow_column_fn: Callable[[str | None, str], bool] | None = None,
    outer_sources: Sequence[_RelationScope] = (),
    outer_named_sources: Mapping[str, _RelationScope] | None = None,
    validate_predicates: bool = False,
) -> _RelationScope:
    if node is None:
        return _RelationScope(columns=[], unresolved=True)
    if isinstance(node, sql_exp.Subquery):
        return _analyze_sql_ast(
            node.this,
            outer_ctes,
            configured_cols_lower,
            base_table_schemas,
            dialect,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            validate_predicates=validate_predicates,
        )

    ctes = dict(outer_ctes)
    with_clause = node.args.get("with_")
    if isinstance(with_clause, sql_exp.With):
        for cte in with_clause.expressions:
            if not isinstance(cte, sql_exp.CTE):
                continue
            cte_scope = _analyze_sql_ast(
                cte.this,
                ctes,
                configured_cols_lower,
                base_table_schemas,
                dialect,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                validate_predicates=validate_predicates,
            )
            alias_cols = [
                c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                for c in (cte.alias_column_names or [])
            ]
            alias_cols = [c for c in alias_cols if c]
            if alias_cols:
                relabeled_slots = [
                    _ColumnSlot(
                        name=alias_cols[idx] if idx < len(alias_cols) else slot.name,
                        strategy=slot.strategy,
                        is_pure_count=slot.is_pure_count,
                        source_cols=slot.source_cols,
                        is_literal_only=slot.is_literal_only,
                        is_unresolved=slot.is_unresolved,
                        is_explicitly_allowed=slot.is_explicitly_allowed,
                        is_normalized_col=slot.is_normalized_col,
                    )
                    for idx, slot in enumerate(cte_scope.slots)
                ]
                cte_scope = _RelationScope(
                    columns=[(s.name, s.strategy) for s in relabeled_slots],
                    slots=relabeled_slots,
                    unresolved=cte_scope.unresolved,
                )
            cte_alias = (cte.alias or "").lower()
            if cte_alias:
                ctes[cte_alias] = cte_scope

    if isinstance(node, (sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
        left_scope = _analyze_sql_ast(
            node.this,
            ctes,
            configured_cols_lower,
            base_table_schemas,
            dialect,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            validate_predicates=validate_predicates,
        )
        right_scope = _analyze_sql_ast(
            node.expression,
            ctes,
            configured_cols_lower,
            base_table_schemas,
            dialect,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            outer_sources=outer_sources,
            outer_named_sources=outer_named_sources,
            validate_predicates=validate_predicates,
        )
        max_len = max(len(left_scope.slots), len(right_scope.slots))
        merged_slots: list[_ColumnSlot] = []
        for idx in range(max_len):
            l_slot = left_scope.slots[idx] if idx < len(left_scope.slots) else _ColumnSlot(name=None, is_unresolved=True)
            r_slot = right_scope.slots[idx] if idx < len(right_scope.slots) else _ColumnSlot(name=None, is_unresolved=True)
            out_name = l_slot.name or r_slot.name
            out_unres = l_slot.is_unresolved or r_slot.is_unresolved
            if l_slot.is_pure_count and r_slot.is_pure_count:
                merged_slots.append(_ColumnSlot(name=out_name, strategy={"skip": True}, is_pure_count=True))
                continue
            out_strat = _merge_strategies(l_slot.strategy, r_slot.strategy)
            if out_unres:
                out_strat = _merge_strategies(
                    out_strat,
                    {
                        "kind": "SENSITIVE",
                        "strategy": "pseudonym",
                        "detector": "fail_closed:unresolved_union",
                        "fail_closed": True,
                    },
                )
            merged_slots.append(
                _ColumnSlot(
                    name=out_name,
                    strategy=out_strat,
                    is_pure_count=False,
                    source_cols=tuple(dict.fromkeys(l_slot.source_cols + r_slot.source_cols)),
                    is_literal_only=l_slot.is_literal_only and r_slot.is_literal_only,
                    is_unresolved=out_unres,
                    is_explicitly_allowed=(
                        l_slot.is_explicitly_allowed
                        and r_slot.is_explicitly_allowed
                        and out_strat is None
                        and not out_unres
                    ),
                    is_normalized_col=l_slot.is_normalized_col and r_slot.is_normalized_col and not out_unres,
                )
            )
        return _RelationScope(
            columns=[(s.name, s.strategy) for s in merged_slots],
            slots=merged_slots,
            unresolved=left_scope.unresolved or right_scope.unresolved,
        )

    if not isinstance(node, sql_exp.Select):
        return _RelationScope(columns=[], unresolved=True)

    local_sources: dict[str, _RelationScope] = {}
    ordered_sources: list[_RelationScope] = []
    star_slots: list[_ColumnSlot] = []
    has_base_tables = False
    unresolved_source = False

    def _resolve_source_item(item: sql_exp.Expression | None) -> _RelationScope | None:
        nonlocal has_base_tables, unresolved_source
        if item is None:
            return None
        if isinstance(item, sql_exp.Subquery):
            sub_scope = _analyze_sql_ast(
                item.this,
                ctes,
                configured_cols_lower,
                base_table_schemas,
                dialect,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                outer_sources=outer_sources,
                outer_named_sources=outer_named_sources,
                validate_predicates=validate_predicates,
            )
            sub_alias_cols = [
                c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                for c in (item.alias_column_names or [])
            ]
            sub_alias_cols = [c for c in sub_alias_cols if c]
            if sub_alias_cols:
                relabeled_sub = [
                    _ColumnSlot(
                        name=sub_alias_cols[idx] if idx < len(sub_alias_cols) else slot.name,
                        strategy=slot.strategy,
                        is_pure_count=slot.is_pure_count,
                        source_cols=slot.source_cols,
                        is_literal_only=slot.is_literal_only,
                        is_unresolved=slot.is_unresolved,
                        is_explicitly_allowed=slot.is_explicitly_allowed,
                        is_normalized_col=slot.is_normalized_col,
                    )
                    for idx, slot in enumerate(sub_scope.slots)
                ]
                sub_scope = _RelationScope(
                    columns=[(s.name, s.strategy) for s in relabeled_sub],
                    slots=relabeled_sub,
                    unresolved=sub_scope.unresolved,
                )
            if sub_scope.unresolved:
                unresolved_source = True
            alias = (item.alias or "").lower()
            if alias:
                local_sources[alias] = sub_scope
            ordered_sources.append(sub_scope)
            return sub_scope
        if isinstance(item, sql_exp.Table):
            tname = (item.name or "").lower()
            db_name = (item.db or "").lower()
            full_tname = f"{db_name}.{tname}" if db_name else tname
            alias = (item.alias or item.name or "").lower()
            if not db_name and tname in ctes:
                scope = ctes[tname]
                if scope.unresolved:
                    unresolved_source = True
                if alias:
                    local_sources[alias] = scope
                ordered_sources.append(scope)
                return scope
            has_base_tables = True
            schema_cols = base_table_schemas.get(full_tname) or base_table_schemas.get(tname)
            if schema_cols:
                tbl_alias_cols = [
                    c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                    for c in (item.alias_column_names or [])
                ]
                tbl_alias_cols = [c for c in tbl_alias_cols if c]
                base_slots: list[_ColumnSlot] = []
                for idx, cname in enumerate(schema_cols):
                    strat, allowed = _strategy_for_base_column(
                        cname,
                        configured_cols_lower,
                        source_table=tname,
                        table_col_strategies=table_col_strategies,
                        allow_column_fn=allow_column_fn,
                    )
                    base_slots.append(
                        _ColumnSlot(
                            name=tbl_alias_cols[idx] if idx < len(tbl_alias_cols) else cname,
                            strategy=strat,
                            is_pure_count=False,
                            source_cols=((tname, cname.lower()),),
                            is_literal_only=False,
                            is_unresolved=False,
                            is_explicitly_allowed=allowed,
                            is_normalized_col=True,
                        )
                    )
                base_scope = _RelationScope(
                    columns=[(s.name, s.strategy) for s in base_slots],
                    slots=base_slots,
                    unresolved=False,
                )
                if alias:
                    local_sources[alias] = base_scope
                ordered_sources.append(base_scope)
                return base_scope
            unresolved_source = True
            return None
        unresolved_source = True
        return None

    from_clause = node.args.get("from_")
    if isinstance(from_clause, sql_exp.From):
        from_scope = _resolve_source_item(from_clause.this)
        if from_scope is not None:
            star_slots.extend(from_scope.slots)

    join_on_exprs: list[sql_exp.Expression] = []
    for join in node.args.get("joins") or []:
        if not isinstance(join, sql_exp.Join):
            continue
        if join.args.get("on") is not None:
            join_on_exprs.append(join.args["on"])
        right_scope = _resolve_source_item(join.this)
        if right_scope is None:
            continue
        using_names = [
            str(u.name).lower()
            for u in (join.args.get("using") or [])
            if getattr(u, "name", None)
        ]
        is_natural = str(join.args.get("method") or "").upper() == "NATURAL"
        if using_names or is_natural:
            dedup_set = (
                set(using_names)
                if using_names
                else {s.name.lower() for s in star_slots if s.name}
            )
            updated_left: list[_ColumnSlot] = []
            for lslot in star_slots:
                llow = (lslot.name or "").lower()
                if llow in dedup_set and not _is_masking_strategy(lslot.strategy):
                    rslot = right_scope.slot_by_name.get(llow)
                    if rslot is not None and _is_masking_strategy(rslot.strategy):
                        lslot = _ColumnSlot(
                            name=lslot.name,
                            strategy=rslot.strategy,
                            is_pure_count=False,
                            source_cols=tuple(dict.fromkeys(lslot.source_cols + rslot.source_cols)),
                            is_unresolved=lslot.is_unresolved or rslot.is_unresolved,
                            is_explicitly_allowed=lslot.is_explicitly_allowed and rslot.is_explicitly_allowed,
                            is_normalized_col=lslot.is_normalized_col and rslot.is_normalized_col,
                        )
                updated_left.append(lslot)
            right_remaining = [
                rslot
                for rslot in right_scope.slots
                if (rslot.name or "").lower() not in dedup_set
            ]
            if dialect in {"postgres", "postgresql"}:
                if using_names:
                    using_order = {u: idx for idx, u in enumerate(using_names)}
                    coalesced = [
                        item
                        for item in updated_left
                        if (item.name or "").lower() in using_order
                    ]
                    coalesced.sort(key=lambda item: using_order[(item.name or "").lower()])
                    left_remaining = [
                        item
                        for item in updated_left
                        if (item.name or "").lower() not in using_order
                    ]
                else:
                    right_names = {(s.name or "").lower() for s in right_scope.slots if s.name}
                    coalesced = [
                        item
                        for item in updated_left
                        if (item.name or "").lower() in right_names
                    ]
                    left_remaining = [
                        item
                        for item in updated_left
                        if (item.name or "").lower() not in right_names
                    ]
                star_slots = coalesced + left_remaining + right_remaining
            elif dialect == "mysql":
                left_names = {(s.name or "").lower() for s in updated_left if s.name}
                right_names = {(s.name or "").lower() for s in right_scope.slots if s.name}
                coalesced_set = set(using_names) if using_names else (left_names & right_names)
                left_remaining = [
                    item
                    for item in updated_left
                    if (item.name or "").lower() not in coalesced_set
                ]
                if str(join.args.get("side") or "").upper() == "RIGHT":
                    left_by_low = {(s.name or "").lower(): s for s in updated_left if s.name}
                    coalesced_right: list[_ColumnSlot] = []
                    for rslot in right_scope.slots:
                        rlow = (rslot.name or "").lower()
                        if rlow in coalesced_set:
                            lslot = left_by_low.get(rlow)
                            merged_strat = _merge_strategies(rslot.strategy, lslot.strategy if lslot else None)
                            coalesced_right.append(
                                _ColumnSlot(
                                    name=rslot.name,
                                    strategy=merged_strat,
                                    source_cols=tuple(dict.fromkeys(rslot.source_cols + (lslot.source_cols if lslot else ()))),
                                    is_unresolved=rslot.is_unresolved or (lslot.is_unresolved if lslot else False),
                                    is_explicitly_allowed=(
                                        rslot.is_explicitly_allowed
                                        and (lslot.is_explicitly_allowed if lslot else True)
                                        and merged_strat is None
                                    ),
                                    is_normalized_col=rslot.is_normalized_col and (lslot.is_normalized_col if lslot else True),
                                )
                            )
                    star_slots = coalesced_right + right_remaining + left_remaining
                else:
                    coalesced = [
                        item
                        for item in updated_left
                        if (item.name or "").lower() in coalesced_set
                    ]
                    star_slots = coalesced + left_remaining + right_remaining
            else:
                star_slots = updated_left + right_remaining
        else:
            star_slots.extend(right_scope.slots)

    eff_outer_named = {**(outer_named_sources or {})}
    if validate_predicates:
        for on_expr in join_on_exprs:
            _validate_predicate_expr(
                on_expr,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=eff_outer_named,
                outer_ctes=ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )
        for clause_key in ("where", "having", "qualify"):
            clause_node = node.args.get(clause_key)
            if clause_node is not None:
                _validate_predicate_expr(
                    getattr(clause_node, "this", clause_node),
                    local_sources=local_sources,
                    ordered_sources=ordered_sources,
                    outer_sources=outer_sources,
                    outer_named_sources=eff_outer_named,
                    outer_ctes=ctes,
                    configured_cols_lower=configured_cols_lower,
                    base_table_schemas=base_table_schemas,
                    table_col_strategies=table_col_strategies,
                    allow_column_fn=allow_column_fn,
                    dialect=dialect,
                )
        for extra_clause in ("group", "order"):
            clause_node = node.args.get(extra_clause)
            if clause_node is not None:
                for expr_item in getattr(clause_node, "expressions", []) or []:
                    _validate_nested_predicates_in_expr(
                        expr_item,
                        local_sources=local_sources,
                        ordered_sources=ordered_sources,
                        outer_sources=outer_sources,
                        outer_named_sources=eff_outer_named,
                        outer_ctes=ctes,
                        configured_cols_lower=configured_cols_lower,
                        base_table_schemas=base_table_schemas,
                        table_col_strategies=table_col_strategies,
                        allow_column_fn=allow_column_fn,
                        dialect=dialect,
                    )

    out_slots: list[_ColumnSlot] = []
    for proj in node.expressions:
        if isinstance(proj, sql_exp.Star):
            if unresolved_source or not star_slots:
                unresolved_source = True
            out_slots.extend(star_slots)
            continue
        if isinstance(proj, sql_exp.Column) and isinstance(proj.this, sql_exp.Star):
            tbl = (proj.table or "").lower()
            if tbl in local_sources and not local_sources[tbl].unresolved:
                out_slots.extend(local_sources[tbl].slots)
            else:
                unresolved_source = True
            continue
        if isinstance(proj, sql_exp.Alias):
            out_name: str | None = proj.alias or None
            inner = proj.this
        else:
            out_name = proj.alias_or_name or None
            inner = proj

        if validate_predicates:
            _validate_nested_predicates_in_expr(
                inner,
                local_sources=local_sources,
                ordered_sources=ordered_sources,
                outer_sources=outer_sources,
                outer_named_sources=eff_outer_named,
                outer_ctes=ctes,
                configured_cols_lower=configured_cols_lower,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=allow_column_fn,
                dialect=dialect,
            )

        slot = _eval_expr_slot(
            inner,
            out_name,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            star_slots=star_slots,
            outer_sources=outer_sources,
            outer_named_sources=eff_outer_named,
            has_base_tables=has_base_tables,
            outer_ctes=ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=allow_column_fn,
            dialect=dialect,
            validate_predicates=validate_predicates,
        )
        out_slots.append(slot)

    return _RelationScope(
        columns=[(s.name, s.strategy) for s in out_slots],
        slots=out_slots,
        unresolved=unresolved_source,
    )


def _quote_table_for_dialect(db: str, table: str, dialect: str) -> str:
    q = "`" if dialect == "mysql" else '"'

    def _q(ident: str) -> str:
        return f"{q}{ident.replace(q, q + q)}{q}"

    if db:
        return f"{_q(db)}.{_q(table)}"
    return _q(table)


def _probe_base_table_schemas_for_stars(
    conn: Any,
    sql: str,
    cfg: Any,
    *,
    all_tables: bool = False,
) -> dict[str, list[str]]:
    """Resolve referenced base tables' ordinal column lists via the open read-only connection."""
    dialect_raw = str(getattr(cfg, "dialect", "") or "").strip().lower()
    sqlglot_dialect = {
        "postgres": "postgres",
        "postgresql": "postgres",
        "mysql": "mysql",
        "sqlite": "sqlite",
        "duckdb": "duckdb",
    }.get(dialect_raw, "postgres")
    sanitized_sql = sanitize_sql_for_audit(
        sql,
        dialect=dialect_raw or None,
        redact_double_quotes=False,
    )
    if not sanitized_sql or sanitized_sql == "<redacted invalid SQL>":
        return {}
    try:
        ast = sqlglot.parse_one(sanitized_sql, read=sqlglot_dialect)
    except Exception:
        return {}
    if not all_tables and ast.find(sql_exp.Star) is None:
        return {}

    cte_names = {
        (cte.alias or "").lower()
        for cte in ast.find_all(sql_exp.CTE)
        if getattr(cte, "alias", None)
    }
    schemas: dict[str, list[str]] = {}
    for tbl in ast.find_all(sql_exp.Table):
        tname = (tbl.name or "").strip()
        if not tname or tname.lower() in cte_names:
            continue
        db_name = (tbl.db or "").strip()
        key_full = f"{db_name.lower()}.{tname.lower()}" if db_name else tname.lower()
        if key_full in schemas and tname.lower() in schemas:
            continue
        probe_sql = f"SELECT * FROM {_quote_table_for_dialect(db_name, tname, sqlglot_dialect)} WHERE 1 = 0"
        cur = conn.cursor()
        try:
            cur.execute(probe_sql)
            cols = [str(desc[0]) for desc in (cur.description or [])]
            if cols:
                schemas.setdefault(tname.lower(), cols)
                if db_name:
                    schemas[key_full] = cols
        except Exception:
            continue
        finally:
            cur.close()
    return schemas


def _build_configured_cols_lower(cfg: Any, rules_dict: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    configured_cols_lower: dict[str, Mapping[str, Any]] = {}
    for k, v in (getattr(cfg, "masking_columns", {}) or {}).items():
        if isinstance(v, Mapping):
            configured_cols_lower[str(k).lower()] = v
    if isinstance(rules_dict.get("columns"), Mapping):
        for k, v in rules_dict["columns"].items():
            if isinstance(v, Mapping):
                configured_cols_lower.setdefault(str(k).lower(), v)
    return configured_cols_lower


def _parse_sqlglot_ast(sql: str, cfg: Any) -> tuple[sql_exp.Expression | None, str]:
    dialect_raw = str(getattr(cfg, "dialect", "") or "").strip().lower()
    sqlglot_dialect = {
        "postgres": "postgres",
        "postgresql": "postgres",
        "mysql": "mysql",
        "sqlite": "sqlite",
        "duckdb": "duckdb",
    }.get(dialect_raw, "postgres")
    try:
        return sqlglot.parse_one(sql, read=sqlglot_dialect), sqlglot_dialect
    except Exception:
        return None, sqlglot_dialect


def _normalize_schema_maps(
    base_table_schemas: Mapping[str, Sequence[str]] | None,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
) -> tuple[dict[str, Sequence[str]], dict[str, dict[str, Mapping[str, Any]]] | None]:
    norm_schemas = {str(k).lower(): v for k, v in (base_table_schemas or {}).items()}
    norm_strats = (
        {
            str(tk).lower(): {str(ck).lower(): cv for ck, cv in tmap.items()}
            for tk, tmap in table_col_strategies.items()
        }
        if table_col_strategies is not None
        else None
    )
    return norm_schemas, norm_strats


def validate_masked_query_predicates(
    sql: str,
    cfg: Any,
    rules_dict: Mapping[str, Any],
    *,
    base_table_schemas: Mapping[str, Sequence[str]] | None = None,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    allow_column_fn: Callable[[str | None, str], bool] | None = None,
) -> None:
    """Validate WHERE / HAVING / JOIN ON / CASE WHEN / QUALIFY predicates via sqlglot AST before executing masked queries."""
    ast, sqlglot_dialect = _parse_sqlglot_ast(sql, cfg)
    if ast is None:
        raise SqlValidationError("Query rejected: unable to parse SQL safely for masked execution.")
    configured_cols_lower = _build_configured_cols_lower(cfg, rules_dict)
    norm_schemas, norm_strats = _normalize_schema_maps(base_table_schemas, table_col_strategies)
    _analyze_sql_ast(
        ast,
        {},
        configured_cols_lower,
        norm_schemas,
        sqlglot_dialect,
        table_col_strategies=norm_strats,
        allow_column_fn=allow_column_fn,
        validate_predicates=True,
    )


def _infer_positional_strategies_from_sql(
    sql: str,
    columns: Sequence[str],
    cfg: Any,
    rules_dict: Mapping[str, Any],
    *,
    base_table_schemas: Mapping[str, Sequence[str]] | None = None,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    allow_column_fn: Callable[[str | None, str], bool] | None = None,
) -> list[dict[str, Any] | None]:
    """Infer output masking strategies strictly by output column position (fail-closed on AST mismatch/errors)."""
    ast, sqlglot_dialect = _parse_sqlglot_ast(sql, cfg)
    configured_cols_lower = _build_configured_cols_lower(cfg, rules_dict)
    norm_schemas, norm_strats = _normalize_schema_maps(base_table_schemas, table_col_strategies)
    fail_closed_strat: dict[str, Any] = {
        "kind": "SENSITIVE",
        "strategy": "pseudonym",
        "detector": "fail_closed:unresolved_ast",
        "fail_closed": True,
    }
    if ast is None:
        out: list[dict[str, Any] | None] = []
        for col in columns:
            st, _ = _strategy_for_base_column(col, configured_cols_lower)
            out.append(_merge_strategies(st, fail_closed_strat))
        return out

    root_scope = _analyze_sql_ast(
        ast,
        {},
        configured_cols_lower,
        norm_schemas,
        sqlglot_dialect,
        table_col_strategies=norm_strats,
        allow_column_fn=allow_column_fn,
        validate_predicates=False,
    )

    if len(root_scope.slots) == len(columns):
        resolved: list[dict[str, Any] | None] = []
        for col, slot in zip(columns, root_scope.slots):
            if slot.is_pure_count:
                resolved.append({"skip": True})
                continue
            if slot.is_explicitly_allowed:
                resolved.append({"allow_skip": True})
                continue
            st = slot.strategy
            if slot.is_unresolved:
                st = _merge_strategies(st, fail_closed_strat)
            out_col_st, _ = _strategy_for_base_column(col, configured_cols_lower)
            resolved.append(_merge_strategies(st, out_col_st))
        return resolved

    # AST projection count mismatch -> fail closed per column while preserving stronger known strategies
    fallback_out: list[dict[str, Any] | None] = []
    for col in columns:
        slot = root_scope.slot_by_name.get(col.lower())
        st = slot.strategy if slot is not None else None
        out_col_st, _ = _strategy_for_base_column(col, configured_cols_lower)
        merged = _merge_strategies(_merge_strategies(st, out_col_st), fail_closed_strat)
        fallback_out.append(merged)
    return fallback_out


def _infer_alias_strategies_from_sql(
    sql: str,
    columns: Sequence[str],
    cfg: Any,
    rules_dict: Mapping[str, Any],
    *,
    base_table_schemas: Mapping[str, Sequence[str]] | None = None,
    table_col_strategies: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    allow_column_fn: Callable[[str | None, str], bool] | None = None,
) -> dict[str, dict[str, Any]]:
    """Propagate sensitive column strategies across CTEs, subqueries, UNIONs, and aliases via sqlglot AST."""
    positional = _infer_positional_strategies_from_sql(
        sql,
        columns,
        cfg,
        rules_dict,
        base_table_schemas=base_table_schemas,
        table_col_strategies=table_col_strategies,
        allow_column_fn=allow_column_fn,
    )
    final_inferred: dict[str, dict[str, Any]] = {}
    for col_name, strat in zip(columns, positional):
        if strat is None or strat.get("allow_skip"):
            continue
        if col_name in final_inferred:
            merged = _merge_strategies(final_inferred[col_name], strat)
            if merged is not None:
                final_inferred[col_name] = merged
        else:
            final_inferred[col_name] = strat
    return final_inferred

_ALLOWED_START_KEYWORDS = frozenset({"SELECT", "WITH", "EXPLAIN"})

_FORBIDDEN_SQL_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "REPLACE",
        "MERGE",
        "UPSERT",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "RENAME",
        "GRANT",
        "REVOKE",
        "CALL",
        "EXEC",
        "EXECUTE",
        "DO",
        "SET",
        "USE",
        "LOCK",
        "UNLOCK",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "BEGIN",
        "START",
        "PREPARE",
        "DEALLOCATE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "ANALYZE",
        "REINDEX",
        "LOAD",
        "HANDLER",
        "SHUTDOWN",
        "KILL",
        "FLUSH",
        "RESET",
        "PURGE",
        "OUTFILE",
        "DUMPFILE",
        "COPY",
        "INTO",
        "LOAD_FILE",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_EXECUTE_SERVER_PROGRAM",
        "LO_IMPORT",
        "LO_EXPORT",
    }
)

_SENSITIVE_COL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SECRET",
        re.compile(
            r"(secret|password|passwd|pwd|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth[_-]?key|(?:access|auth|refresh|bearer|session|csrf|jwt|oauth|api)[_-]?token|(?<![a-z0-9])(?<!total_)(?<!input_)(?<!output_)(?<!prompt_)(?<!completion_)(?<!cached_)(?<!used_)(?<!max_)(?<!min_)(?<!avg_)token(?!s\b|[_-]?(?:count|usage|used|sum|total|limit|budget|rate|price|cost|pack))(?![a-z0-9])|密钥|私钥|密码|口令)",
            re.IGNORECASE,
        ),
    ),
    (
        "ID_CARD",
        re.compile(
            r"(id[_-]?card|idcard|id[_-]?no|id[_-]?num|identity|ssn|passport|national[_-]?id|身份证|证件号)",
            re.IGNORECASE,
        ),
    ),
    (
        "PHONE",
        re.compile(
            r"(phone|mobile|cellphone|cell[_-]?no|tel(?:ephone|[_-]?no)?|手机|电话|联系方式)",
            re.IGNORECASE,
        ),
    ),
    (
        "ACCOUNT",
        re.compile(
            r"(bank|card[_-]?no|card[_-]?num|iban|swift|acct|account[_-]?no|account[_-]?num|bank[_-]?account|银行|卡号|账号)",
            re.IGNORECASE,
        ),
    ),
    (
        "EMAIL",
        re.compile(r"(e[-_]?mail|邮箱)", re.IGNORECASE),
    ),
    (
        "IDENTIFIER",
        re.compile(
            r"(统一社会信用代码|社会信用代码|信用代码|许可证号|许可证编号|许可编号|证照号|证照编号|备案号|备案编号|营业执照|执照号|注册号|登记号|风险记录\s*id|公权力风险\s*id|风险流水号|风险\s*id|流水号|机关代码|区划代码|行政区划|组织机构代码|纳税人识别号|税务登记号|(?:^|[^a-z0-9])(?:license[_-]?no|license[_-]?num(?:ber)?|license[_-]?code|license[_-]?id|permit[_-]?no|permit[_-]?num(?:ber)?|permit[_-]?code|permit[_-]?id|credit[_-]?code|social[_-]?credit[_-]?code|uscc|org[_-]?code|agency[_-]?code|region[_-]?code|area[_-]?code|division[_-]?code|admin[_-]?code|record[_-]?id|risk[_-]?id|serial[_-]?no|serial[_-]?num(?:ber)?|registration[_-]?no|reg[_-]?no|filing[_-]?no|taxpayer[_-]?id|tax[_-]?id|business[_-]?license)(?:$|[^a-z0-9]))",
            re.IGNORECASE,
        ),
    ),
    (
        "AMOUNT",
        re.compile(
            r"(salary|wage|payroll|income|bonus|compensation|pay[_-]?rate|amount|price|fee|revenue|balance|cost|payment|薪资|工资|薪酬|金额|收入|回款|报价)",
            re.IGNORECASE,
        ),
    ),
    (
        "ADDRESS",
        re.compile(r"(address|addr|street|home[_-]?loc|residence|住址|地址)", re.IGNORECASE),
    ),
    (
        "ORG",
        re.compile(
            r"(company|corp(?:oration)?|org(?:anization)?|enterprise|customer|client|vendor|supplier|merchant|title|entity[_-]?name|subject[_-]?name|dept(?:[_-]?name)?|department|agency|bureau|authority|(?:^|[^a-z0-9])entity(?:$|[^a-z0-9])|公司|企业|客户|抬头|单位|主体名称|企业名称|单位名称|机构名称|触发机关|机关)",
            re.IGNORECASE,
        ),
    ),
    (
        "PERSON",
        re.compile(
            r"((?:^|_)name$|emp[_-]?name|user[_-]?name|username|real[_-]?name|full[_-]?name|first[_-]?name|last[_-]?name|contact|owner|person|姓名|联系人|负责人)",
            re.IGNORECASE,
        ),
    ),
)

_FALLBACK_TEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHONE", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "ID_CARD",
        re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    ),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("ACCOUNT", re.compile(r"(?<!\d)(?:62\d{14,17}|4\d{15}|5[1-5]\d{14})(?!\d)")),
    (
        "AMOUNT",
        re.compile(
            r"(?:[￥¥$]\s*\d[\d,]*(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:万|亿|万元|亿元)|[一二三四五六七八九十百千万亿两]+万[一二三四五六七八九十零]*)"
        ),
    ),
    (
        "SECRET",
        re.compile(r"(?:(?:密码|密钥|口令|token|secret|api[_-]?key)\s*[:：=为]\s*)([^\s,;，；]+)", re.IGNORECASE),
    ),
)


class DbServiceError(Exception):
    def __init__(self, message: str, *, status_code: int = 400, code: str = "db_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class ConnectionNotFoundError(DbServiceError):
    def __init__(self, connection: str) -> None:
        super().__init__(
            f"Unknown database connection: {connection}",
            status_code=404,
            code="connection_not_found",
        )


class NoConnectionsConfiguredError(ConnectionNotFoundError):
    """No connection is configured at all, as opposed to an unknown alias among configured ones."""

    def __init__(self) -> None:
        DbServiceError.__init__(
            self,
            "No database connections are configured in safe-data-daemon",
            status_code=404,
            code="NO_CONNECTIONS_CONFIGURED",
        )


class WriteCredentialNotConfiguredError(DbServiceError):
    def __init__(self, connection: str) -> None:
        super().__init__(
            f"Write credentials are not configured for connection: {connection}",
            status_code=403,
            code="write_credential_missing",
        )


class SqlValidationError(DbServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400, code="sql_validation_failed")


class StagingNotFoundError(DbServiceError):
    def __init__(self, staging_id: str) -> None:
        super().__init__(
            f"Staging snapshot not found: {staging_id}",
            status_code=404,
            code="staging_not_found",
        )


class StagingHashMismatchError(DbServiceError):
    def __init__(self, message: str = "staging_hash does not match the frozen staging snapshot") -> None:
        super().__init__(message, status_code=409, code="staging_hash_mismatch")


class StagingTargetChangedError(DbServiceError):
    def __init__(self, staging_id: str, connection: str) -> None:
        super().__init__(
            f"Staging '{staging_id}' was not prepared for the write target that connection '{connection}' "
            "has now; run the pipeline again",
            status_code=409,
            code="staging_target_changed",
        )


class WriteTargetUnreadableError(DbServiceError):
    def __init__(self, connection: str) -> None:
        super().__init__(
            f"The write target of connection '{connection}' cannot be read from its configuration; "
            "fix its write DSN in connections.local.yaml before staging rows for it",
            status_code=409,
            code="write_target_unreadable",
        )


class NonTransactionalEngineError(DbServiceError):
    def __init__(self, table: str, engine: str) -> None:
        super().__init__(
            f"Target MySQL table '{table}' uses non-transactional engine '{engine}' (InnoDB required)",
            status_code=409,
            code="non_transactional_engine",
        )


class CommitExecutionError(DbServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="commit_execution_failed")


class ConnectionConfigInvalidError(DbServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400, code="invalid_connection_config")


class ConnectionAlreadyExistsError(DbServiceError):
    def __init__(self, connection: str) -> None:
        super().__init__(
            f"A connection named '{connection}' already exists",
            status_code=409,
            code="connection_already_exists",
        )


class ConnectionsConfigUnreadableError(DbServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409, code="connections_config_unreadable")


@dataclass(slots=True)
class ConnectionConfig:
    name: str
    dialect: str  # "mysql" | "postgresql" | "sqlite"
    read_dsn: str | None = None
    write_dsn: str | None = None
    read_params: dict[str, Any] = field(default_factory=dict)
    write_params: dict[str, Any] = field(default_factory=dict)
    schema: str | None = None
    max_rows_browse: int = DEFAULT_BROWSE_MAX_ROWS
    query_timeout_seconds: int = 30
    masking_columns: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_any(
        cls,
        name: str,
        raw: Mapping[str, Any] | ConnectionConfig | DatabaseConnectionConfig,
    ) -> ConnectionConfig:
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, DatabaseConnectionConfig):
            # Neither the ssl setting nor a sqlite file is a write grant: without a write DSN the connection is
            # read-only. ssl reaches the write account through read_params, without standing in for credentials.
            return cls(
                name=raw.name or name,
                dialect=raw.dialect,
                read_dsn=raw.read_dsn,
                write_dsn=raw.write_dsn,
                read_params={"ssl": raw.ssl} if raw.ssl is not None else {},
                max_rows_browse=raw.max_rows_browse,
                query_timeout_seconds=raw.query_timeout_seconds,
            )

        raw_dialect = str(raw.get("dialect") or raw.get("type") or raw.get("driver") or "").strip().lower()
        if raw_dialect in {"pg", "postgres", "postgresql"}:
            dialect = "postgresql"
        elif raw_dialect in {"mysql", "mariadb", "pymysql"}:
            dialect = "mysql"
        elif raw_dialect in {"sqlite", "sqlite3"}:
            dialect = "sqlite"
        else:
            dsn_hint = str(
                raw.get("read_dsn")
                or raw.get("readonly_dsn")
                or raw.get("ro_dsn")
                or raw.get("dsn")
                or raw.get("path")
                or ""
            ).lower()
            if dsn_hint.startswith(("postgres://", "postgresql://")):
                dialect = "postgresql"
            elif dsn_hint.startswith(("mysql://", "mysql+pymysql://")):
                dialect = "mysql"
            elif (
                dsn_hint.startswith("sqlite:")
                or dsn_hint.endswith((".db", ".sqlite", ".sqlite3"))
                or dsn_hint == ":memory:"
            ):
                dialect = "sqlite"
            else:
                raise DbServiceError(
                    f"Unsupported or missing dialect for connection '{name}': {raw_dialect!r}",
                    status_code=400,
                    code="invalid_connection_config",
                )

        read_section = raw.get("read") or raw.get("readonly") or raw.get("ro") or {}
        write_section = raw.get("write") or raw.get("readwrite") or raw.get("rw") or {}
        read_params = dict(read_section) if isinstance(read_section, Mapping) else {}
        write_params = dict(write_section) if isinstance(write_section, Mapping) else {}

        read_dsn = (
            raw.get("read_dsn")
            or raw.get("readonly_dsn")
            or raw.get("ro_dsn")
            or read_params.get("dsn")
            or raw.get("dsn")
            or raw.get("path")
        )
        write_dsn = (
            raw.get("write_dsn")
            or raw.get("readwrite_dsn")
            or raw.get("rw_dsn")
            or write_params.get("dsn")
        )

        if not read_params and not read_dsn:
            base_params = {
                k: raw[k]
                for k in ("host", "port", "user", "username", "password", "database", "dbname", "path", "ssl", "charset")
                if k in raw
            }
            if base_params:
                read_params = base_params

        return cls(
            name=name,
            dialect=dialect,
            read_dsn=str(read_dsn) if read_dsn else None,
            write_dsn=str(write_dsn) if write_dsn else None,
            read_params=read_params,
            write_params=write_params,
            schema=str(raw["schema"]) if raw.get("schema") else None,
            max_rows_browse=int(raw.get("max_rows_browse", DEFAULT_BROWSE_MAX_ROWS)),
            query_timeout_seconds=int(raw.get("query_timeout_seconds", 30)),
            masking_columns=dict(raw.get("masking_columns") or {}),
        )

    from_mapping = from_any


def _tokenize_sql(sql: str) -> list[tuple[str, str]]:
    """Tokenize SQL into (kind, value) skipping whitespace and standard comments.

    Shares _lex_sql_spans with sanitize_sql_for_audit so validator and sanitizer never drift.
    """
    tokens: list[tuple[str, str]] = []
    for kind, start, end in _lex_sql_spans(sql, allow_plain_backslash_escape=True):
        if kind == "COMMENT":
            continue
        val = sql[start:end]
        tokens.append((kind, val.upper() if kind == "WORD" else val))
    return tokens


def validate_readonly_sql(sql: str) -> str:
    """Validate single-statement read-only SQL (SELECT / WITH / EXPLAIN only)."""
    if not isinstance(sql, str) or not sql.strip():
        raise SqlValidationError("SQL statement must not be empty")

    tokens = _tokenize_sql(sql)
    if not tokens:
        raise SqlValidationError("SQL statement contains no executable tokens")

    semi_positions = [idx for idx, (kind, _) in enumerate(tokens) if kind == "SEMI"]
    if semi_positions:
        if len(semi_positions) > 1 or semi_positions[0] != len(tokens) - 1:
            raise SqlValidationError("Stacked queries (multiple statements) are not allowed")
        tokens = tokens[:-1]
        if not tokens:
            raise SqlValidationError("SQL statement must not be empty")

    first_kind, first_val = tokens[0]
    if first_kind != "WORD" or first_val not in _ALLOWED_START_KEYWORDS:
        raise SqlValidationError(
            f"Only single-statement SELECT, WITH, or EXPLAIN queries are allowed (got {first_val!r})"
        )

    words = [val for kind, val in tokens if kind == "WORD"]
    for idx, word in enumerate(words):
        if word in _FORBIDDEN_SQL_KEYWORDS:
            raise SqlValidationError(f"Forbidden SQL keyword in read-only query: {word}")
        if word == "FOR" and idx + 1 < len(words) and words[idx + 1] in {"UPDATE", "SHARE", "NO", "KEY"}:
            raise SqlValidationError("Row-locking FOR UPDATE/SHARE clauses are not allowed in read-only queries")

    cleaned = sql.strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].rstrip()
    return cleaned


def compute_commit_id(staging_id: str, staging_hash: str) -> str:
    return hashlib.sha256(f"{staging_id}:{staging_hash}".encode("utf-8")).hexdigest()


def detect_sensitive_column_kind(column_name: str) -> str | None:
    if not column_name:
        return None
    for kind, pattern in _SENSITIVE_COL_PATTERNS:
        if kind == "IDENTIFIER":
            if match_strong_identifier_header(column_name) or pattern.search(column_name):
                return "IDENTIFIER"
            continue
        if pattern.search(column_name):
            return kind
    if match_strong_identifier_header(column_name):
        return "IDENTIFIER"
    return None


def _validate_identifier(ident: str, label: str = "identifier") -> str:
    if not isinstance(ident, str) or not _SAFE_IDENT_RE.match(ident):
        raise DbServiceError(f"Unsafe SQL {label}: {ident!r}", status_code=400, code="unsafe_identifier")
    return ident


def _quote_ident(dialect: str, ident: str) -> str:
    clean = _validate_identifier(ident)
    if dialect == "mysql":
        return f"`{clean}`"
    return f'"{clean}"'


def _serialize_cell(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, decimal.Decimal):
        return float(value) if value % 1 else int(value)
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)


def _sanitize_export_filename(output_name: str | None) -> str:
    raw = os.path.basename((output_name or "export.xlsx").strip())
    raw = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", raw).strip(" .")
    if not raw:
        raw = "export.xlsx"
    if not raw.lower().endswith(".xlsx"):
        raw = f"{raw}.xlsx"
    return raw


def _bucket_amount(value: Any) -> str:
    try:
        num = float(str(value).replace(",", "").replace("￥", "").replace("¥", "").replace("$", "").strip())
    except ValueError:
        return "[AMOUNT_REDACTED]"
    abs_num = abs(num)
    if abs_num < 1_000:
        step = 100
    elif abs_num < 10_000:
        step = 1_000
    elif abs_num < 100_000:
        step = 5_000
    else:
        step = 100_000
    lo = int(abs_num // step) * step
    hi = lo + step
    sign = "-" if num < 0 else ""
    if step >= 100_000:
        return f"{sign}{lo // 10_000}万–{hi // 10_000}万"
    if step >= 1_000:
        return f"{sign}{lo // 1_000}k–{hi // 1_000}k"
    return f"{sign}{lo}–{hi}"


def _audit_source_for_dialect(dialect: str) -> Literal["mysql", "pg"]:
    return "mysql" if dialect == "mysql" else "pg"


_HOST_RE = re.compile(r"[A-Za-z0-9._-]+")
_IPV6_RE = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
_DATABASE_RE = re.compile(r"[\w.$-]+")
_DEFAULT_PORT = {"mysql": 3306, "postgresql": 5432}
_DSN_SCHEME = {"mysql": "mysql", "postgresql": "postgresql"}
# Where a PostgreSQL connection goes and as whom, as libpq reads it. hostaddr is its own target: libpq connects
# to the address and verifies the certificate against the host.
_PG_TARGET_KEYS = ("host", "hostaddr", "port", "dbname", "user")
_PG_INDIRECT_TARGET_KEYS = frozenset({"service", "servicefile"})
# The keys a libpq URI carries in its authority and path; every other key of a keyword string goes in its query.
_CONNINFO_AUTHORITY_KEYS = frozenset({"host", "port", "dbname", "user", "password"})
# Keys that open a write account or target in the driver; only these make write_params count as a write credential.
_WRITE_CREDENTIAL_PARAM_KEYS = frozenset(
    {"dsn", "host", "port", "user", "username", "password", "database", "dbname", "path"}
)
# Parameters that say where a connection goes or as whom it connects. They belong to one account and never
# cross from the read account to the write one, unlike driver settings such as ssl and charset.
_TARGET_PARAM_KEYS = _WRITE_CREDENTIAL_PARAM_KEYS | _PG_INDIRECT_TARGET_KEYS | {"hostaddr"}
_PG_HAND_EDIT_MESSAGE = (
    "The stored DSN of this PostgreSQL connection cannot be rewritten safely from the panel; "
    "edit connections.local.yaml by hand"
)
_WRITE_CREDENTIAL_UNEDITABLE_MESSAGE = (
    "The stored write credential cannot be rebuilt from the panel; "
    "edit connections.local.yaml by hand or clear it with clearWriteCredential"
)
_TABLE_COUNT_SQL = {
    "sqlite": "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'",
    "mysql": "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE()",
    "postgresql": "SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = %s",
}


@dataclass(frozen=True, slots=True, repr=False)
class _DsnParts:
    host: str | None
    port: int | None
    database: str | None
    user: str | None
    password: str | None  # decoded
    # The password as it can go straight back into a DSN: keeps the stored encoding and ${ENV_VAR} spelling.
    password_text: str | None
    # The other parameters, as a raw URL query (`name=value` pieces joined by '&').
    query: str


def _is_plain_host(host: str) -> bool:
    """A hostname, an IPv4 address, or an IPv6 address: never a stray fragment of a credential."""
    return bool(_HOST_RE.fullmatch(host)) or (host.count(":") >= 2 and bool(_IPV6_RE.fullmatch(host)))


def _libpq_values(dsn: str) -> dict[str, str] | None:
    """What libpq reads out of a PostgreSQL URI or keyword string, or None when libpq rejects it."""
    try:
        from psycopg.conninfo import conninfo_to_dict

        return conninfo_to_dict(dsn)
    except Exception:
        return None


def _query_key(piece: str) -> str:
    """The parameter name of a raw `name=value` query piece, as libpq reads it.

    Decoded ('+' stays '+'), and without the whitespace around the name that libpq ignores: '? password=old'
    and '?password =old' are 'password=old', and would otherwise outlive a new password typed above them.
    """
    return urllib.parse.unquote(piece.partition("=")[0]).strip().lower()


def _quote_stored(value: str | None) -> str | None:
    """Percent-encode a value decoded from a stored DSN, leaving every ${ENV_VAR} inside as written."""
    if value is None:
        return None
    return "".join(
        "${" + part + "}" if index % 2 else urllib.parse.quote(part, safe="")
        for index, part in enumerate(_ENV_PLACEHOLDER_RE.split(value))
    )


def _postgres_url(parts: _DsnParts, user_text: str | None) -> str:
    """The URI a PostgreSQL DSN is rebuilt as from its parts and the parameters that were kept."""
    userinfo = user_text or ""
    if parts.password_text is not None:
        userinfo += ":" + parts.password_text
    host = f"[{parts.host}]" if parts.host and ":" in parts.host else parts.host or ""
    if parts.port is not None:
        host += f":{parts.port}"
    url = f"postgresql://{userinfo}@{host}/{parts.database or ''}"
    return f"{url}?{parts.query}" if parts.query else url


def _parse_postgres_dsn(dsn: str) -> _DsnParts | None:
    """Split a PostgreSQL URI or keyword string as libpq reads it, or None when that is not lossless.

    libpq takes host, port, dbname, user, and password from the query as readily as from a URI's authority,
    the query winning where both have them. So the parts come from libpq itself, and those keys never stay
    in the query: left there, an old password would outlive a new one typed above it. Every other parameter
    is kept as written, and libpq has to read the rebuilt URI exactly as the original, or the DSN is not
    offered for a rewrite at all.
    """
    values = _libpq_values(dsn)
    if values is None:
        return None
    host, port, database, user, password = (
        values.get(key) for key in ("host", "port", "dbname", "user", "password")
    )
    # Several hosts, a socket directory, a port list: not one target that a form can show field by field.
    if host is not None and not _is_plain_host(host):
        return None
    if database is not None and not _DATABASE_RE.fullmatch(database):
        return None
    if port is not None and not (port.isascii() and port.isdigit()):
        return None
    if _URL_DSN_RE.match(dsn):
        try:
            split = urllib.parse.urlsplit(dsn)
        except ValueError:
            return None
        pieces = split.query.split("&")
        keys = [_query_key(piece) for piece in pieces]
        # The stored spelling of user and password survives wherever the query does not replace them.
        user_text = split.username if split.username is not None and "user" not in keys else _quote_stored(user)
        password_text = (
            split.password if split.password is not None and "password" not in keys else _quote_stored(password)
        )
        query = "&".join(piece for piece, key in zip(pieces, keys) if key not in _CONNINFO_AUTHORITY_KEYS)
    else:
        user_text, password_text = _quote_stored(user), _quote_stored(password)
        query = "&".join(
            f"{key}={_quote_stored(value)}"
            for key, value in values.items()
            if key not in _CONNINFO_AUTHORITY_KEYS
        )
    parts = _DsnParts(host, int(port) if port else None, database or None, user, password, password_text, query)
    return parts if _libpq_values(_postgres_url(parts, user_text)) == values else None


def _parse_dsn(dialect: str, dsn: str | None) -> _DsnParts | None:
    """Split a DSN into its parts, or return None when it is not a plain host/port/database target.

    The passwords come back decoded: never log, serialize, or copy them into an error.
    """
    if not dsn:
        return None
    if dialect == "postgresql":
        return _parse_postgres_dsn(dsn)
    if not _URL_DSN_RE.match(dsn):
        return None
    try:
        split = urllib.parse.urlsplit(dsn)
        port = split.port
    except ValueError:
        return None
    if not split.hostname:
        return None
    parts = _DsnParts(
        host=split.hostname,
        port=port,
        database=urllib.parse.unquote(split.path.lstrip("/")) or None,
        user=urllib.parse.unquote(split.username) if split.username is not None else None,
        password=urllib.parse.unquote(split.password) if split.password is not None else None,
        password_text=split.password,
        query=split.query,
    )
    # Anything else (a raw '/' or '@' inside a password...) cannot be shown field by field.
    if parts.host is not None and not _is_plain_host(parts.host):
        return None
    if parts.database is not None and not _DATABASE_RE.fullmatch(parts.database):
        return None
    return parts


def _parts_from_params(params: Mapping[str, Any]) -> _DsnParts | None:
    if not params:
        return None
    port = params.get("port")
    user = params.get("user") or params.get("username")
    password = params.get("password")
    return _DsnParts(
        host=params.get("host"),
        port=int(port) if str(port or "").isdigit() else None,
        database=params.get("database") or params.get("dbname"),
        user=user,
        password=password,
        password_text=_quote_stored(password) if isinstance(password, str) and password else None,
        query="",
    )


def _quote_dsn_component(value: str, *, secret: bool = False) -> str:
    """Percent-encode a DSN user or password typed in the panel so that no character can break the DSN.

    A password that is exactly one ${SAFE_DATA_DB_*} placeholder is kept as written, for the loader to expand:
    the panel may name a database credential of that namespace, never another variable of the host. Every
    other value, in every other field, is literal.
    """
    placeholder = _ENV_PLACEHOLDER_RE.fullmatch(value)
    if secret and placeholder and placeholder.group(1).startswith(PANEL_SECRET_ENV_PREFIX):
        return value
    return urllib.parse.quote(value, safe="")


def _sqlite_path_of(dsn: str | None, params: Mapping[str, Any] | None = None) -> str | None:
    """The file a sqlite DSN names, without the URI parameters of a `file:` URI (mode=ro and the like)."""
    try:
        raw = _resolve_sqlite_path(dsn, params or {})
    except DbServiceError:
        return None
    if raw.startswith("file:"):
        raw = urllib.parse.unquote(raw[len("file:") :].split("?", 1)[0].split("#", 1)[0])
    return raw or None


def _panel_connection_summary(name: str, cfg: ConnectionConfig) -> dict[str, Any]:
    """Panel-only view of a connection: where it points and which secrets exist, never the secrets."""
    sqlite = cfg.dialect == "sqlite"
    read_dsn_parts = _parse_dsn(cfg.dialect, cfg.read_dsn)
    write_dsn_parts = _parse_dsn(cfg.dialect, cfg.write_dsn)
    read = read_dsn_parts or _parts_from_params(cfg.read_params)
    write = write_dsn_parts or _parts_from_params(cfg.write_params)

    sqlite_path = _sqlite_path_of(cfg.read_dsn, cfg.read_params) if sqlite else None

    # The port is only known once the DSN could be read; then a missing one means the dialect's default.
    port = read.port if read else None
    if port is None and read_dsn_parts is not None:
        port = _DEFAULT_PORT.get(cfg.dialect)

    # A password that cannot be located (unparseable DSN) is reported as present, so the UI never
    # treats the credential as empty and offers to overwrite it.
    has_read_password = bool(read.password) if read else False
    has_write_password = bool(write.password) if write else False
    has_write_credential = _has_write_credential(cfg)
    return {
        "name": name,
        "dialect": cfg.dialect,
        "hasWriteCredential": has_write_credential,
        "host": read.host if read else None,
        "port": port,
        "database": read.database if read else None,
        "user": read.user if read else None,
        "sqlitePath": sqlite_path,
        "hasPassword": (not sqlite) and (has_read_password or (bool(cfg.read_dsn) and read_dsn_parts is None)),
        "writeUser": None if sqlite else (write.user if write else None),
        "hasWritePassword": (not sqlite)
        and has_write_credential
        and (has_write_password or (bool(cfg.write_dsn) and write_dsn_parts is None)),
        "maxRowsBrowse": cfg.max_rows_browse,
        "queryTimeoutSeconds": cfg.query_timeout_seconds,
    }


def _has_write_credential(cfg: ConnectionConfig) -> bool:
    """Only an explicit write DSN, or write parameters that name a place or an account, make a connection writable."""
    return bool(cfg.write_dsn) or any(
        cfg.write_params.get(key) is not None for key in _WRITE_CREDENTIAL_PARAM_KEYS
    )


def _write_connection_args(cfg: ConnectionConfig) -> tuple[str | None, dict[str, Any]]:
    """The DSN and parameters a write connection is opened with.

    Driver settings kept with the read account (ssl, charset) apply to the write account as well; nothing
    that names a place or an account crosses over.
    """
    shared = {key: value for key, value in cfg.read_params.items() if key not in _TARGET_PARAM_KEYS}
    return cfg.write_dsn, {**shared, **cfg.write_params}


def _sqlite_write_target(dsn: str | None, params: Mapping[str, Any], connection: str) -> tuple[str, str]:
    """The file a sqlite write connection opens, as an absolute path, and the parameters of its `file:` URI.

    SQLite reads the path of a `file:` URI percent-decoded and keeps the parameters: mode=memory makes a path
    the name of another database, which is then not a file to make absolute.
    """
    try:
        raw = _resolve_sqlite_path(dsn, params)
    except DbServiceError:
        raw = ""
    if not raw:
        raise WriteTargetUnreadableError(connection)
    if raw == ":memory:":
        return (raw, "")
    if not raw.startswith("file:"):
        return (os.path.abspath(raw), "")
    path, _, query = raw[len("file:") :].partition("?")
    path = urllib.parse.unquote(path)
    parameters = [tuple(urllib.parse.unquote(part).lower() for part in piece.partition("=")[::2]) for piece in query.split("&")]
    if not path or ("mode", "memory") in parameters:
        return (path, query)  # an in-memory database, named by the path as written
    return (os.path.abspath(path), query)


def _mysql_write_target(dsn: str | None, params: Mapping[str, Any], connection: str) -> tuple[Any, ...]:
    """Where pymysql connects and as whom: read exactly as the opener reads a DSN and the parameters beside it."""
    kwargs: dict[str, Any] = {}
    if dsn:
        try:
            parsed = urllib.parse.urlparse(dsn)
            if parsed.hostname:
                kwargs["host"] = parsed.hostname
            if parsed.port:
                kwargs["port"] = parsed.port
            if parsed.username:
                kwargs["user"] = urllib.parse.unquote(parsed.username)
            database = parsed.path.lstrip("/")
            if database:
                kwargs["database"] = database
        except ValueError:  # a port or an IPv6 literal that urlparse cannot read: the opener fails the same way
            raise WriteTargetUnreadableError(connection) from None
    for key, name in (
        ("host", "host"),
        ("port", "port"),
        ("user", "user"),
        ("username", "user"),
        ("database", "database"),
        ("dbname", "database"),
    ):
        if key in params and params[key] is not None:
            try:
                kwargs[name] = int(params[key]) if name == "port" else params[key]
            except (TypeError, ValueError):
                raise WriteTargetUnreadableError(connection) from None
    return (
        kwargs.get("host") or "localhost",  # pymysql's own default
        kwargs.get("port") or _DEFAULT_PORT["mysql"],
        kwargs.get("database"),
        kwargs.get("user"),
    )


def _postgres_write_target(dsn: str | None, params: Mapping[str, Any], connection: str) -> tuple[Any, ...]:
    """Where libpq connects and as whom: hostaddr included, a comma-separated host or port list as a whole.

    psycopg hands the DSN to libpq, so libpq's own reading of it is the target. Without a DSN, psycopg gets the
    parameters as keywords, where the port is an integer and username and dbname override user and database;
    a hostaddr parameter is not among the ones the opener passes on.
    """
    if any(params.get(key) is not None for key in _PG_INDIRECT_TARGET_KEYS):
        raise WriteTargetUnreadableError(connection)
    if dsn:
        values = _libpq_values(dsn)
        if values is None:
            raise WriteTargetUnreadableError(connection)
        if any(values.get(key) is not None for key in _PG_INDIRECT_TARGET_KEYS):
            raise WriteTargetUnreadableError(connection)
        return tuple(values.get(key) for key in _PG_TARGET_KEYS)

    def param(*keys: str) -> Any:
        return next((params[key] for key in keys if params.get(key) is not None), None)

    port = param("port")
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):  # the opener would fail on it the same way
            raise WriteTargetUnreadableError(connection) from None
    return (param("host"), None, port, param("dbname", "database"), param("username", "user"))


def write_target_fingerprint(cfg: ConnectionConfig) -> str:
    """A digest of a connection's write target: its dialect and where the write account lives, never its password.

    A staging freezes it when it is created, and approving the staging has to find the connection on the same
    target: under one name the write account may have been moved to another database, or the connection deleted
    and created again elsewhere, in between. The target is read the way the write connection is opened, so that
    rotating a password leaves the fingerprint as it is. A connection without a write credential has no target,
    and one whose write DSN libpq cannot read has none that could be told from any other: both raise, and
    nothing is staged or committed for them. The DSN itself is never digested, password included.
    """
    if cfg.dialect == "postgresql" and any(
        cfg.write_params.get(key) is not None for key in _PG_INDIRECT_TARGET_KEYS
    ):
        raise WriteTargetUnreadableError(cfg.name)
    if not _has_write_credential(cfg):
        raise WriteCredentialNotConfiguredError(cfg.name)
    dsn, params = _write_connection_args(cfg)
    if cfg.dialect == "sqlite":
        target = _sqlite_write_target(dsn, params, cfg.name)
    elif cfg.dialect == "mysql":
        target = _mysql_write_target(dsn, params, cfg.name)
    else:
        target = _postgres_write_target(dsn, params, cfg.name)
    material = json.dumps([cfg.dialect, cfg.schema, *target], separators=(",", ":"), default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class _ConnectionForm:
    """A validated panel form. host/port/database/user/password_text are only set for MySQL and PostgreSQL."""

    dialect: str
    host: str | None
    port: int | None
    database: str | None
    user: str | None
    password_text: str | None
    sqlite_path: str | None
    query: str
    # A sqlite DSN kept as written, a `file:` URI's mode=ro included, because the form names the same file.
    stored_dsn: str | None = None

    def read_dsn(self) -> str:
        if self.dialect == "sqlite":
            return self.stored_dsn or self.sqlite_path or ""
        return self.url_dsn(self.user or "", self.password_text)

    def url_dsn(self, user: str, password_text: str | None) -> str:
        """A DSN for `user` on this host/port/database; `password_text` must already be encoded.

        A port or database that is unset stays unset: a write DSN rebuilt from a stored one keeps its own defaults.
        """
        userinfo = _quote_dsn_component(user)
        if password_text is not None:
            userinfo += ":" + password_text
        host = f"[{self.host}]" if self.host and ":" in self.host else self.host
        if self.port is not None:
            host += f":{self.port}"
        dsn = f"{_DSN_SCHEME[self.dialect]}://{userinfo}@{host}/{self.database or ''}"
        return f"{dsn}?{self.query}" if self.query else dsn


def _normalize_sqlite_path(raw: str | None) -> str:
    if raw is None:
        raise ConnectionConfigInvalidError("A sqlite connection needs sqlitePath")
    if raw == ":memory:":
        return raw
    if "\x00" in raw:
        raise ConnectionConfigInvalidError("'sqlitePath' contains a NUL character")
    if _ENV_PLACEHOLDER_RE.search(raw):
        # It would reach the YAML as written, where the loader expands placeholders.
        raise ConnectionConfigInvalidError("'sqlitePath' may not contain a '${...}' environment variable reference")
    try:
        expanded = os.path.expanduser(raw)
    except RuntimeError:
        raise ConnectionConfigInvalidError("'sqlitePath' could not be expanded") from None
    if not os.path.isabs(expanded):
        raise ConnectionConfigInvalidError("'sqlitePath' must be an absolute path")
    return os.path.normpath(expanded)


def _names_the_same_sqlite_file(stored_dsn: str | None, path: str) -> bool:
    """Whether a stored sqlite DSN names the file that `path` (already normalized) names.

    The stored DSN is read with its ${ENV_VAR} expanded, as the daemon opens it: the panel shows that path,
    so an edit that leaves it alone has to find the file in a DSN written with a placeholder in it.
    """
    if stored_dsn is None:
        return False
    try:
        return _normalize_sqlite_path(_sqlite_path_of(expand_dsn_env_vars("sqlite", stored_dsn))) == path
    except (DbServiceError, ConnectionDsnExpansionError):
        return False


def _without_hostaddr(query: str) -> str:
    """The query string without hostaddr, which would keep the connection on the address of the old host.

    The pieces are filtered as written: decoded and encoded again, a literal '+' would come back as a space
    (/a+b becoming /a b in a certificate path).
    """
    return "&".join(piece for piece in query.split("&") if _query_key(piece) != "hostaddr")


def _assert_pg_url_says_the_form(url: _ConnectionForm, user: str, password_text: str | None, *, host_changed: bool) -> None:
    """What libpq reads out of a rebuilt PostgreSQL URL has to be exactly what the form put into it.

    libpq takes host, port, database, user, and password from the query as readily as from the authority, so a
    parameter left behind there, under a spelling the rewrite above does not know, would send the connection
    elsewhere with the stored password. The URL is read with its ${ENV_VAR} expanded, as the driver gets it,
    and by libpq itself. hostaddr keeps a connection on the address of a former host, so it only stays with
    its own host.
    """
    try:
        whole = _libpq_values(expand_dsn_env_vars("postgresql", url.url_dsn(user, password_text)))
        # The same URL without its query: libpq's own reading of the account the form wrote, decoded by libpq.
        account = _libpq_values(
            expand_dsn_env_vars("postgresql", replace(url, query="").url_dsn(user, password_text))
        )
    except ConnectionDsnExpansionError:
        raise ConnectionConfigInvalidError(_PG_HAND_EDIT_MESSAGE) from None
    if whole is None or account is None:
        raise ConnectionConfigInvalidError(_PG_HAND_EDIT_MESSAGE)
    expected = {
        "host": url.host,
        "port": str(url.port) if url.port is not None else None,
        "dbname": url.database,
        "user": user,
        "password": account.get("password"),
    }
    for key, wanted in expected.items():
        if whole.get(key) != wanted:
            raise ConnectionConfigInvalidError(_PG_HAND_EDIT_MESSAGE)
    if host_changed and "hostaddr" in whole:
        raise ConnectionConfigInvalidError(_PG_HAND_EDIT_MESSAGE)


def _validate_connection_form(
    form: ConnectionFormRequest,
    *,
    dialect: str,
    stored: DatabaseConnectionConfig | ConnectionConfig | None,
) -> _ConnectionForm:
    """Check a panel form against its dialect, carrying over what the form left blank from `stored`."""
    stored_dsn = stored.read_dsn if stored is not None and stored.dialect == dialect else None
    if dialect == "sqlite":
        for label, value in (
            ("host", form.host),
            ("port", form.port),
            ("database", form.database),
            ("user", form.user),
            ("password", form.password),
        ):
            if value is not None:
                raise ConnectionConfigInvalidError(f"'{label}' does not apply to a sqlite connection")
        path = _normalize_sqlite_path(form.sqlite_path)
        same_file = _names_the_same_sqlite_file(stored_dsn, path)
        return _ConnectionForm("sqlite", None, None, None, None, None, path, "", stored_dsn if same_file else None)

    if form.sqlite_path is not None:
        raise ConnectionConfigInvalidError("'sqlitePath' only applies to a sqlite connection")
    host, database, user = form.host, form.database, form.user
    if host is None or database is None or user is None:
        missing = [label for label, value in (("host", host), ("database", database), ("user", user)) if value is None]
        raise ConnectionConfigInvalidError(f"A {dialect} connection needs {', '.join(missing)}")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not _is_plain_host(host):
        raise ConnectionConfigInvalidError("'host' must be a hostname, an IPv4 address, or a bracketed IPv6 address")
    if not _DATABASE_RE.fullmatch(database):
        raise ConnectionConfigInvalidError("'database' may only contain letters, digits, '_', '-', '.', and '$'")

    stored_parts = _parse_dsn(dialect, stored_dsn)
    if dialect == "postgresql" and stored_dsn and stored_parts is None:
        # Rebuilt from the form alone, such a DSN (several hosts, a socket directory, a parameter that does not
        # survive the rewrite) would silently lose settings, its TLS settings included.
        raise ConnectionConfigInvalidError(_PG_HAND_EDIT_MESSAGE)
    port = form.port or (stored_parts.port if stored_parts else None) or _DEFAULT_PORT[dialect]
    password_text = None
    if form.password is not None:
        password_text = _quote_dsn_component(form.password, secret=True)
    elif stored_parts is not None:
        # A stored password is only good for the account it was stored with. Sent to another host, port,
        # database, or user it would hand that server a credential that was never meant for it.
        if stored_parts.password and (host, port, database, user) != (
            stored_parts.host,
            stored_parts.port or _DEFAULT_PORT[dialect],
            stored_parts.database,
            stored_parts.user,
        ):
            raise ConnectionConfigInvalidError("Password must be re-entered when changing host, port, database, or user")
        password_text = stored_parts.password_text  # as stored: its encoding and ${ENV_VAR} spelling stay intact
    elif stored_dsn:
        raise ConnectionConfigInvalidError(
            "'password' is required: the stored credential uses a format that cannot be carried over"
        )
    query = stored_parts.query if stored_parts else ""
    host_changed = stored_parts is not None and host != stored_parts.host
    if host_changed:
        query = _without_hostaddr(query)
    validated = _ConnectionForm(dialect, host, port, database, user, password_text, None, query)
    if dialect == "postgresql":
        _assert_pg_url_says_the_form(validated, user, password_text, host_changed=host_changed)
    return validated


def _write_dsn_after_edit(
    form: _ConnectionForm,
    *,
    write_user: str | None,
    write_password: str | None,
    stored_write_dsn: str | None,
) -> str | None:
    """The write DSN an edit leaves behind, for the dialect of `form`.

    The form says where the read account lives, never where the write account does. A connection's first write
    credential is created there, as the only target the form knows. A stored one is kept as written unless its
    own user or password changes, and is then rebuilt on its own host, port, database, and parameters: never
    on the read account's host, which would move the write account there.
    """
    if write_user is None:
        if write_password is not None:
            raise ConnectionConfigInvalidError("'writeUser' is required when 'writePassword' is given")
        return stored_write_dsn  # the form left the write credential alone

    stored = _parse_dsn(form.dialect, stored_write_dsn)
    if write_password is None and stored is not None and write_user == stored.user:
        return stored_write_dsn  # the same account: untouched, host, port, and parameters included
    if stored_write_dsn and (stored is None or not stored.host):
        # A local socket, or a DSN that cannot be read: it names no host to rebuild on.
        raise ConnectionConfigInvalidError(_WRITE_CREDENTIAL_UNEDITABLE_MESSAGE)
    base = stored if stored_write_dsn else form
    if write_password is not None:
        password_text = _quote_dsn_component(write_password, secret=True)
    else:
        password_text = stored.password_text if stored is not None else None
    rebuilt = replace(form, host=base.host, port=base.port, database=base.database, query=base.query)
    if form.dialect == "postgresql":
        # What libpq reads has to be what was put in, here as for the read account. A hostaddr stays: the write
        # account is rebuilt on its own host, or on the read host, whose former address the form's query lost.
        _assert_pg_url_says_the_form(rebuilt, write_user, password_text, host_changed=False)
    return rebuilt.url_dsn(write_user, password_text)


def _driver_error_text(exc: Exception) -> str:
    args = getattr(exc, "args", None)
    if isinstance(args, tuple) and len(args) == 2 and isinstance(args[0], int) and isinstance(args[1], str):
        return args[1]  # pymysql reports (errno, message)
    return str(exc)


_CONNECTION_ERROR_CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Authentication failed", re.compile(r"access denied|authentication failed|invalid password|login failed", re.I)),
    (
        "Unknown user or role",
        re.compile(r'(?:role|user|username) "[^"]*" does not exist|invalid username', re.I),
    ),
    ("Database not found", re.compile(r"unknown database|database .*does not exist", re.I)),
    ("Host rejected by server", re.compile(r"not allowed to connect|pg_hba\.conf", re.I)),
    ("Server is starting up or shutting down", re.compile(r"starting up|shutting down|the database system is", re.I)),
    ("Too many connections", re.compile(r"too many connections", re.I)),
    ("Could not open database file", re.compile(r"unable to open database file|out of memory", re.I)),
    ("Database is locked", re.compile(r"database (?:table )?is locked", re.I)),
    ("TLS/SSL handshake failed", re.compile(r"\bssl\b|\btls\b|certificate", re.I)),
    (
        "Could not resolve host",
        re.compile(
            r"getaddrinfo|name or service not known|nodename nor servname|could not translate host name|no such host",
            re.I,
        ),
    ),
    ("Timed out", re.compile(r"timed? ?out|timeout", re.I)),
    (
        "Connection refused or unreachable",
        re.compile(
            r"can't connect|cannot connect|connection refused|connection reset|unreachable|no route to host"
            r"|broken pipe|server closed the connection|unexpected eof",
            re.I,
        ),
    ),
)
# A DSN inside a message, without the punctuation that merely follows it.
_RE_DSN_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]*[^\s'\"<>,;:.)\]}]")
# key=value, key: value, and their quoted ("password": "...") spellings.
_RE_SECRET_ASSIGNMENT = re.compile(r"(?i)\b(password|pwd)['\"]?\s*[=:]\s*[^\s,;)\]}]+")
_RE_WHITESPACE_RUN = re.compile(r"\s+")
# From this length up a password is scrubbed wherever it turns up; a shorter one only where it stands on its
# own. As a bare substring the password "e" turns "Access denied" into "Acc<redacted>ss d<redacted>ni<redacted>d".
_MIN_PASSWORD_LENGTH_TO_SCRUB = 4
_RE_STANDALONE_SECRET = r"(?<!\w){}(?!\w)"


def _connection_secrets(cfg: ConnectionConfig) -> tuple[list[str], list[str]]:
    """Every form a connection's DSNs, then its passwords, can take inside a driver message, longest first."""
    dsns: set[str] = set()
    passwords: set[str] = set()
    for dsn, params in ((cfg.read_dsn, cfg.read_params), (cfg.write_dsn, cfg.write_params)):
        parts = _parse_dsn(cfg.dialect, dsn)
        if dsn:
            dsns.update((dsn, urllib.parse.quote(dsn, safe=""), urllib.parse.unquote(dsn)))
        for candidate in (
            parts.password if parts else None,
            parts.password_text if parts else None,
            params.get("password"),
        ):
            if isinstance(candidate, str) and candidate:
                passwords.update((candidate, urllib.parse.quote(candidate, safe=""), urllib.parse.unquote(candidate)))
    return sorted(dsns, key=len, reverse=True), sorted(passwords, key=len, reverse=True)


def _safe_connection_error_message(exc: Exception, secrets: tuple[Sequence[str], Sequence[str]]) -> str:
    """Turn a driver exception into a message the panel may show: no password, no DSN, bounded length."""
    raw = _driver_error_text(exc)
    dsns, passwords = secrets
    # What is known goes first, and whole. The patterns after them would cut a password that holds a run of
    # digits or a quote in two and leave both halves in the message.
    detail = raw
    for dsn in dsns:
        detail = detail.replace(dsn, "<redacted-dsn>")
    for password in passwords:  # longest first: a whole DSN is already gone before the password inside it
        if len(password) >= _MIN_PASSWORD_LENGTH_TO_SCRUB:
            detail = detail.replace(password, "<redacted>")
        else:
            # On its own it is a driver echoing the password, never an ordinary word.
            detail = re.sub(_RE_STANDALONE_SECRET.format(re.escape(password)), "<redacted>", detail)
    detail = _RE_SECRET_ASSIGNMENT.sub(r"\1=<redacted>", _RE_DSN_IN_TEXT.sub("<redacted-dsn>", detail))
    detail = _sanitize_db_error(detail)
    detail = _RE_WHITESPACE_RUN.sub(" ", detail).strip()
    if len(detail) > CONNECTION_TEST_ERROR_MAX_CHARS:
        detail = detail[: CONNECTION_TEST_ERROR_MAX_CHARS - 1] + "…"
    category = next((label for label, pattern in _CONNECTION_ERROR_CATEGORIES if pattern.search(raw)), "Connection failed")
    return f"{category}: {detail}" if detail else category


def _describe_error_position(exc: Exception) -> str:
    """Where a config error happened, without the offending value (a DSN)."""
    if isinstance(exc, ValidationError):
        return " at " + ", ".join(".".join(str(part) for part in error["loc"]) for error in exc.errors())
    mark = getattr(exc, "problem_mark", None)
    return f" at line {mark.line + 1}" if mark is not None else ""


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


def _open_mysql_connection(dsn: str | None, params: Mapping[str, Any], *, timeout: int) -> Any:
    try:
        import pymysql
    except ImportError as exc:
        raise DbServiceError(
            "pymysql is required for MySQL connections",
            status_code=500,
            code="driver_missing",
        ) from exc

    kwargs: dict[str, Any] = {
        "charset": "utf8mb4",
        "autocommit": False,
        "connect_timeout": timeout,
        "read_timeout": timeout,
        "write_timeout": timeout,
    }
    if dsn:
        parsed = urllib.parse.urlparse(dsn)
        if parsed.hostname:
            kwargs["host"] = parsed.hostname
        if parsed.port:
            kwargs["port"] = parsed.port
        if parsed.username:
            kwargs["user"] = urllib.parse.unquote(parsed.username)
        if parsed.password is not None:
            kwargs["password"] = urllib.parse.unquote(parsed.password)
        db_name = parsed.path.lstrip("/")
        if db_name:
            kwargs["database"] = db_name
    for k, target in (
        ("host", "host"),
        ("port", "port"),
        ("user", "user"),
        ("username", "user"),
        ("password", "password"),
        ("database", "database"),
        ("dbname", "database"),
        ("charset", "charset"),
        ("ssl", "ssl"),
    ):
        if k in params and params[k] is not None:
            kwargs[target] = int(params[k]) if target == "port" else params[k]
    return pymysql.connect(**kwargs)


def _open_postgres_connection(dsn: str | None, params: Mapping[str, Any], *, timeout: int) -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise DbServiceError(
            "psycopg is required for PostgreSQL connections",
            status_code=500,
            code="driver_missing",
        ) from exc

    if dsn:
        return psycopg.connect(dsn, autocommit=False, connect_timeout=timeout)
    kwargs: dict[str, Any] = {"autocommit": False, "connect_timeout": timeout}
    for k, target in (
        ("host", "host"),
        ("port", "port"),
        ("user", "user"),
        ("username", "user"),
        ("password", "password"),
        ("database", "dbname"),
        ("dbname", "dbname"),
    ):
        if k in params and params[k] is not None:
            kwargs[target] = int(params[k]) if target == "port" else params[k]
    return psycopg.connect(**kwargs)


def _resolve_sqlite_path(dsn: str | None, params: Mapping[str, Any]) -> str:
    raw = dsn or str(params.get("path") or params.get("database") or "")
    if not raw:
        raise DbServiceError("SQLite connection missing path/dsn", status_code=400, code="invalid_connection_config")
    if raw.startswith("sqlite:///"):
        return raw[len("sqlite:///") :]
    if raw.startswith("sqlite://"):
        return raw[len("sqlite://") :]
    return raw


def _open_sqlite_connection(dsn: str | None, params: Mapping[str, Any], *, read_only: bool) -> sqlite3.Connection:
    path = _resolve_sqlite_path(dsn, params)
    # isolation_level=None lets us manage explicit BEGIN / COMMIT / ROLLBACK deterministically.
    if read_only and path != ":memory:" and not path.startswith("file:"):
        uri = f"file:{urllib.parse.quote(path)}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
    else:
        conn = sqlite3.connect(path, uri=path.startswith("file:"), isolation_level=None, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    if read_only:
        conn.execute("PRAGMA query_only = ON")
    return conn


def _is_unique_violation(dialect: str, exc: Exception) -> bool:
    if dialect == "sqlite" and isinstance(exc, sqlite3.IntegrityError):
        return "UNIQUE" in str(exc).upper()
    if dialect == "mysql":
        args = getattr(exc, "args", ())
        return bool(args and args[0] == 1062)
    if dialect == "postgresql":
        return getattr(exc, "sqlstate", None) == "23505" or "unique" in str(exc).lower()
    return False


class DbService:
    """Multi-dialect (MySQL / PostgreSQL / SQLite) read-only query, export & atomic staging commit service."""

    def __init__(
        self,
        *,
        config: DaemonConfig | None = None,
        connections: ConnectionsConfig | Mapping[str, Mapping[str, Any] | ConnectionConfig | DatabaseConnectionConfig] | None = None,
        exports_dir: Path | str | None = None,
        state: Any = None,
        audit_store: AuditStore | Any = None,
        vault: PlaceholderVault | None = None,
        masking_pipeline: Any = None,
        masking_rules: MaskingRulesConfig | Mapping[str, Any] | None = None,
    ) -> None:
        self._state = state
        self._config = config or (getattr(state, "config", None) if state is not None else None)
        self._audit_store = audit_store or (getattr(state, "audit_store", None) if state is not None else None)
        self._vault: PlaceholderVault = (
            vault
            or (getattr(state, "vault", None) if state is not None else None)
            or (getattr(state, "placeholder_vault", None) if state is not None else None)
            or PlaceholderVault()
        )
        self._masking_pipeline = masking_pipeline
        self._masking_rules_cfg: MaskingRulesConfig | None = None
        self._masking_rules_dict: dict[str, Any] = {}

        resolved_rules = masking_rules or (self._config.masking_rules if self._config is not None else None)
        if isinstance(resolved_rules, MaskingRulesConfig):
            self._masking_rules_cfg = resolved_rules
        elif isinstance(resolved_rules, Mapping):
            self._masking_rules_dict = dict(resolved_rules)

        self._connections: dict[str, ConnectionConfig] = {}
        # Serializes the file read-modify-write cycles below with every swap of _connections.
        self._connections_lock = threading.RLock()
        resolved_conns = connections if connections is not None else (self._config.connections if self._config is not None else None)
        if resolved_conns is not None:
            self.reload_connections(resolved_conns)

        if exports_dir is not None:
            self._exports_dir = Path(exports_dir)
        elif self._config is not None:
            self._exports_dir = self._config.vault_exports_dir
        else:
            self._exports_dir = Path.cwd() / "vault" / "exports"

        self._browse_views: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._exports: dict[str, dict[str, Any]] = {}

    @property
    def policy_version(self) -> str:
        if self._masking_rules_cfg is not None:
            return self._masking_rules_cfg.policy_version
        return str(self._masking_rules_dict.get("policy_version", "v1"))

    def reload_connections(
        self,
        connections: ConnectionsConfig | Mapping[str, Mapping[str, Any] | ConnectionConfig | DatabaseConnectionConfig],
    ) -> None:
        source_map = connections.connections if isinstance(connections, ConnectionsConfig) else connections
        parsed: dict[str, ConnectionConfig] = {}
        for name, cfg in source_map.items():
            parsed[name] = ConnectionConfig.from_any(name, cfg)
        with self._connections_lock:
            self._connections = parsed

    def register_connection(
        self,
        name: str,
        cfg: Mapping[str, Any] | ConnectionConfig | DatabaseConnectionConfig,
    ) -> ConnectionConfig:
        parsed = ConnectionConfig.from_any(name, cfg)
        with self._connections_lock:
            self._connections[name] = parsed
        return parsed

    def list_connections(self) -> list[dict[str, Any]]:
        return [
            {
                "name": cfg.name,
                "dialect": cfg.dialect,
                "hasWriteCredential": _has_write_credential(cfg),
            }
            for cfg in self._connections.values()
        ]

    def list_panel_connections(self) -> list[dict[str, Any]]:
        """Panel-only summaries. They name the host, user and sqlite path, so keep them off the bridge."""
        with self._connections_lock:
            connections = list(self._connections.items())
        return [_panel_connection_summary(name, cfg) for name, cfg in connections]

    def _get_config(self, connection: str) -> ConnectionConfig:
        if not self._connections:
            raise NoConnectionsConfiguredError()
        cfg = self._connections.get(connection)
        if cfg is None:
            raise ConnectionNotFoundError(connection)
        return cfg

    def _connect_readonly(self, cfg: ConnectionConfig) -> Any:
        if cfg.dialect == "mysql":
            conn = _open_mysql_connection(cfg.read_dsn, cfg.read_params, timeout=cfg.query_timeout_seconds)
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute("START TRANSACTION READ ONLY")
            return conn
        if cfg.dialect == "postgresql":
            conn = _open_postgres_connection(cfg.read_dsn, cfg.read_params, timeout=cfg.query_timeout_seconds)
            with conn.cursor() as cur:
                cur.execute("BEGIN TRANSACTION READ ONLY")
            return conn
        if cfg.dialect == "sqlite":
            return _open_sqlite_connection(cfg.read_dsn, cfg.read_params, read_only=True)
        raise DbServiceError(f"Unsupported dialect: {cfg.dialect}")

    def _connect_write(self, cfg: ConnectionConfig) -> Any:
        if not _has_write_credential(cfg):
            raise WriteCredentialNotConfiguredError(cfg.name)
        dsn, params = _write_connection_args(cfg)
        if cfg.dialect == "mysql":
            return _open_mysql_connection(dsn, params, timeout=cfg.query_timeout_seconds)
        if cfg.dialect == "postgresql":
            return _open_postgres_connection(dsn, params, timeout=cfg.query_timeout_seconds)
        if cfg.dialect == "sqlite":
            return _open_sqlite_connection(dsn, params, read_only=False)
        raise DbServiceError(f"Unsupported dialect: {cfg.dialect}")

    def staging_target_fingerprint(self, connection: str) -> str:
        """Where a configured connection writes to, as a digest to freeze on a staging that targets it.

        Raises for a connection that cannot be written to, or whose write target cannot be read.
        """
        return write_target_fingerprint(self._get_config(connection))

    # ------------------------------------------------------------------
    # Panel connection management: persist, hot-reload, and read-only connectivity test
    # ------------------------------------------------------------------

    def _require_config(self) -> DaemonConfig:
        if self._config is None:
            raise DbServiceError(
                "Managing connections needs the daemon configuration",
                status_code=500,
                code="persistence_unavailable",
            )
        return self._config

    def _load_unexpanded_connections(self, path: Path) -> ConnectionsConfig:
        """The file as written, so that a later write keeps ${ENV_VAR} placeholders instead of the secrets."""
        try:
            return load_connections_config(path, expand_env=False)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            # Never log the exception text: a validation error prints the offending value, i.e. a DSN.
            logger.warning(
                "Refusing to rewrite unreadable connections config (%s%s)",
                type(exc).__name__,
                _describe_error_position(exc),
            )
            raise ConnectionsConfigUnreadableError(
                "connections.local.yaml could not be read; fix or remove it before editing connections from the panel"
            ) from None

    @staticmethod
    def _as_loaded_at_startup(unexpanded: ConnectionsConfig) -> ConnectionsConfig:
        """What the daemon would load from these entries: ${ENV_VAR} expanded, a DSN as its driver reads it, then validated."""
        return expand_connections_env(unexpanded)

    def _startup_connections_without(self, name: str) -> ConnectionsConfig:
        """The connections the daemon validated at startup, minus one; nothing here needs re-validation."""
        current = self._require_config().connections
        return current.model_copy(
            update={"connections": {key: value for key, value in current.connections.items() if key != name}}
        )

    def _write_connections_config(self, path: Path, unexpanded: ConnectionsConfig) -> None:
        try:
            write_connections_config(path, unexpanded)
        except OSError as exc:
            logger.error("Could not write the connections config: %s", exc)
            raise DbServiceError(
                "connections.local.yaml could not be written",
                status_code=500,
                code="connections_config_write_failed",
            ) from None

    def _apply_connections_config(self, connections: ConnectionsConfig) -> None:
        """Make `connections` live here and in the state that owns the config path. Callers hold the lock."""
        self.reload_connections(connections)
        state_config = getattr(self._state, "config", None)
        for config in (self._config, state_config):
            if config is not None:
                config.connections = connections

    def save_connection(self, request: ConnectionUpsertRequest) -> dict[str, Any]:
        """Create, edit, or rename a connection in connections.local.yaml and make it live immediately."""
        config = self._require_config()
        path = config.connections_config_path
        with self._connections_lock:
            stored = self._load_unexpanded_connections(path)
            previous = request.previous_name
            old: DatabaseConnectionConfig | None = None
            if previous is None:
                if request.name in stored.connections:
                    raise ConnectionAlreadyExistsError(request.name)
            elif previous != request.name and request.name in stored.connections:
                raise ConnectionAlreadyExistsError(request.name)
            else:
                old = stored.connections.get(previous)
                if old is None:
                    raise ConnectionNotFoundError(previous)

            # A dialect change starts over: none of the old credentials carries across.
            editable = old if old is not None and old.dialect == request.dialect else None
            form = _validate_connection_form(request, dialect=request.dialect, stored=editable)
            write_dsn = None
            if not request.clear_write_credential:
                if request.dialect == "sqlite":
                    # The panel has no write field for sqlite. An explicit write DSN stays as written while the
                    # connection keeps its file, and goes once it names another file, which that DSN does not
                    # point to.
                    write_dsn = editable.write_dsn if editable is not None and form.stored_dsn is not None else None
                else:
                    write_dsn = _write_dsn_after_edit(
                        form,
                        write_user=request.write_user,
                        write_password=request.write_password,
                        stored_write_dsn=editable.write_dsn if editable is not None else None,
                    )

            entry_values: dict[str, Any] = {
                "name": request.name,
                "dialect": request.dialect,
                "read_dsn": form.read_dsn(),
                "write_dsn": write_dsn,
                "ssl": old.ssl if old is not None else None,
                "max_rows_browse": request.max_rows_browse
                if request.max_rows_browse is not None
                else (old.max_rows_browse if old is not None else None),
                "query_timeout_seconds": request.query_timeout_seconds
                if request.query_timeout_seconds is not None
                else (old.query_timeout_seconds if old is not None else None),
            }
            try:
                # Dropping the None keys lets a new connection take the model's own defaults.
                entry = DatabaseConnectionConfig(**{key: value for key, value in entry_values.items() if value is not None})
            except ValidationError:
                raise ConnectionConfigInvalidError("The connection settings are not valid") from None

            # An edited or renamed connection keeps its place in the file.
            updated = {request.name if key == previous else key: value for key, value in stored.connections.items()}
            updated[request.name] = entry
            unexpanded = ConnectionsConfig(connections=updated)
            try:
                live = self._as_loaded_at_startup(unexpanded)
            except (ValidationError, ConfigValidationError) as exc:
                logger.warning("Refusing to write a connections config that would not load (%s)", _describe_error_position(exc))
                raise ConnectionsConfigUnreadableError(
                    "connections.local.yaml would not load after this change; "
                    "check the ${ENV_VAR} placeholders of every connection"
                ) from None
            self._write_connections_config(path, unexpanded)
            self._apply_connections_config(live)
            return {
                "ok": True,
                "connection": _panel_connection_summary(request.name, self._connections[request.name]),
                "connections": self.list_panel_connections(),
            }

    def delete_connection(self, name: str) -> dict[str, Any]:
        """Remove a connection from connections.local.yaml and make the removal live immediately."""
        path = self._require_config().connections_config_path
        with self._connections_lock:
            stored = self._load_unexpanded_connections(path)
            in_file = name in stored.connections
            if not in_file and name not in self._connections:
                raise ConnectionNotFoundError(name)
            if in_file:
                unexpanded = ConnectionsConfig(connections={key: value for key, value in stored.connections.items() if key != name})
                try:
                    live = self._as_loaded_at_startup(unexpanded)
                except (ValidationError, ConfigValidationError):
                    # A remaining entry is broken (edited by hand since startup); still let this one go.
                    live = self._startup_connections_without(name)
                self._write_connections_config(path, unexpanded)
            else:
                live = self._startup_connections_without(name)
            self._apply_connections_config(live)
            return {"ok": True, "deleted": True, "name": name, "connections": self.list_panel_connections()}

    def _unresolved_env_placeholders(self, name: str | None, dsn: str) -> list[str]:
        """${VAR} placeholders of a draft or a saved connection that the daemon environment does not define."""
        sources = [dsn]
        if name is not None and self._config is not None:
            try:
                saved = load_connections_config(self._config.connections_config_path, expand_env=False).connections.get(name)
            except (OSError, ValueError, yaml.YAMLError):
                saved = None
            if saved is not None:
                sources.append(saved.read_dsn)
        unresolved: list[str] = []
        for source in sources:
            for var_name in _ENV_PLACEHOLDER_RE.findall(source):
                if not os.environ.get(var_name) and var_name not in unresolved:
                    unresolved.append(var_name)
        return unresolved

    @staticmethod
    def _connection_test_failure(cfg: ConnectionConfig, started: float, message: str) -> dict[str, Any]:
        return {
            "ok": False,
            "code": "CONNECTION_TEST_FAILED",
            "message": message,
            "dialect": cfg.dialect,
            "durationMs": _elapsed_ms(started),
            "readOnlyVerified": False,
        }

    def test_connection(self, request: ConnectionTestRequest) -> dict[str, Any]:
        """Test a saved connection by name, or an unsaved form draft, without saving anything."""
        started = time.perf_counter()
        if request.dialect is None:
            draft_fields = (request.host, request.port, request.database, request.user, request.password, request.sqlite_path)
            if any(value is not None for value in draft_fields):
                raise ConnectionConfigInvalidError("Send either existingName on its own, or the full draft including dialect")
            if request.existing_name is None:
                raise ConnectionConfigInvalidError("existingName or dialect is required")
            probe = self._get_config(request.existing_name)
            raw_dsn = probe.read_dsn or ""
        else:
            stored = self._get_config(request.existing_name) if request.existing_name is not None else None
            same_dialect = stored if stored is not None and stored.dialect == request.dialect else None
            form = _validate_connection_form(request, dialect=request.dialect, stored=same_dialect)
            raw_dsn = form.read_dsn()
            try:
                # A draft may name a ${SAFE_DATA_DB_*} variable as its password: it is opened with the value.
                expanded_dsn = expand_dsn_env_vars(request.dialect, raw_dsn)
            except ConnectionDsnExpansionError:
                raise ConnectionConfigInvalidError(
                    "An environment variable is used where the DSN cannot hold its value"
                ) from None
            probe = ConnectionConfig(
                name=request.existing_name or "draft",
                dialect=request.dialect,
                read_dsn=expanded_dsn,
                read_params=dict(same_dialect.read_params) if same_dialect is not None else {},
                schema=same_dialect.schema if same_dialect is not None else None,
                query_timeout_seconds=CONNECTION_TEST_TIMEOUT_SECONDS,
            )
        unresolved = self._unresolved_env_placeholders(request.existing_name, raw_dsn)
        if unresolved:
            missing = ", ".join(f"${{{var_name}}}" for var_name in unresolved)
            return self._connection_test_failure(probe, started, f"Environment variable not set in the daemon environment: {missing}")
        return self.test_readonly_connection(probe)

    def test_readonly_connection(self, cfg: ConnectionConfig) -> dict[str, Any]:
        """Open `cfg` read-only, count its tables, and close it. A failed test is reported, never raised."""
        started = time.perf_counter()
        probe = ConnectionConfig(
            name=cfg.name,
            dialect=cfg.dialect,
            read_dsn=cfg.read_dsn,
            read_params=dict(cfg.read_params),
            schema=cfg.schema,
            query_timeout_seconds=CONNECTION_TEST_TIMEOUT_SECONDS,
        )
        try:
            table_count = self._count_tables_readonly(probe, started + CONNECTION_TEST_TIMEOUT_SECONDS)
        except Exception as exc:
            message = _safe_connection_error_message(exc, _connection_secrets(cfg))
            logger.info("Read-only connection test failed for '%s' (%s): %s", cfg.name, type(exc).__name__, message)
            return self._connection_test_failure(cfg, started, message)
        return {
            "ok": True,
            "dialect": cfg.dialect,
            "tableCount": table_count,
            "durationMs": _elapsed_ms(started),
            "readOnlyVerified": True,
        }

    def _count_tables_readonly(self, cfg: ConnectionConfig, deadline: float) -> int:
        conn = self._connect_readonly(cfg)
        try:
            if cfg.dialect == "sqlite":
                row = conn.execute(_TABLE_COUNT_SQL["sqlite"]).fetchone()
            elif cfg.dialect == "mysql":
                with conn.cursor() as cur:
                    cur.execute(_TABLE_COUNT_SQL["mysql"])
                    row = cur.fetchone()
            else:
                # psycopg has no read timeout of its own, so bound the query on the server side.
                remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
                with conn.cursor() as cur:
                    cur.execute("SELECT set_config('statement_timeout', %s, true)", (str(remaining_ms),))
                    cur.fetchall()
                    cur.execute(_TABLE_COUNT_SQL["postgresql"], (cfg.schema or "public",))
                    row = cur.fetchone()
            return int(row[0]) if row else 0
        finally:
            for cleanup in (conn.rollback, conn.close):
                try:
                    cleanup()
                except Exception:
                    pass

    def _tokenize(self, kind: str, plaintext: str) -> str:
        return self._vault.register(kind, plaintext)

    def reveal_token(self, token: str) -> RevealResult:
        return self._vault.reveal(token)

    def _matching_table_rules(
        self,
        connection: str,
        source_table: str | None,
    ) -> list[Any]:
        if not source_table:
            return []
        conn_low = connection.strip().lower()
        tbl_low = source_table.strip().lower()
        tbl_short = tbl_low.rsplit(".", 1)[-1]
        cfg_schema = ""
        conn_cfg = self._connections.get(connection)
        if conn_cfg is not None and conn_cfg.schema:
            cfg_schema = conn_cfg.schema.strip().lower()

        matched: list[Any] = []

        def _rule_matches_key(rk_raw: str) -> bool:
            rk = rk_raw.strip().lower()
            if not rk:
                return False
            if "." not in rk:
                return rk == tbl_short
            parts = rk.split(".")
            if len(parts) == 2:
                prefix, tpart = parts
                if prefix == conn_low and tpart in {tbl_low, tbl_short}:
                    return True
                if cfg_schema and prefix == cfg_schema and tpart == tbl_short and prefix not in {
                    c.lower() for c in self._connections
                }:
                    return True
                return False
            if len(parts) == 3:
                cpart, spart, tpart = parts
                return cpart == conn_low and tpart == tbl_short and (spart == cfg_schema or f"{spart}.{tpart}" == tbl_low)
            return False

        if self._masking_rules_cfg is not None:
            for rk, rule in self._masking_rules_cfg.table_rules.items():
                if _rule_matches_key(str(rk)):
                    matched.append(rule)
        dict_rules = self._masking_rules_dict.get("table_rules")
        if isinstance(dict_rules, Mapping):
            for rk, rule in dict_rules.items():
                if _rule_matches_key(str(rk)):
                    matched.append(rule)
        return matched

    def _is_source_column_allowed(
        self,
        connection: str,
        source_table: str | None,
        source_column: str,
    ) -> bool:
        if not source_table or not source_column:
            return False
        conn_low = connection.strip().lower()
        tbl_low = source_table.strip().lower()
        tbl_short = tbl_low.rsplit(".", 1)[-1]
        col_low = source_column.strip().lower()

        for rule in self._matching_table_rules(connection, source_table):
            allowed_list = (
                rule.get("allowed_columns", [])
                if isinstance(rule, Mapping)
                else getattr(rule, "allowed_columns", [])
            )
            if any(str(c).strip().lower() == col_low for c in (allowed_list or [])):
                return True

        allowed_cols = self._masking_rules_dict.get("allow_columns") or []
        for entry in allowed_cols:
            entry_s = str(entry).strip().lower()
            parts = [p for p in entry_s.split(".") if p]
            if len(parts) == 3:
                e_conn, e_tbl, e_col = parts
                if e_conn == conn_low and e_tbl in {tbl_low, tbl_short} and e_col == col_low:
                    return True
            elif len(parts) == 2:
                e_tbl, e_col = parts
                if e_tbl in {tbl_low, tbl_short} and e_col == col_low:
                    return True
            # Never honor unscoped bare column names across arbitrary tables/aliases.

        if self._state is not None:
            allow_fn = getattr(self._state, "is_column_allowed", None)
            if callable(allow_fn):
                try:
                    if allow_fn(connection, source_table, source_column):
                        return True
                except TypeError:
                    pass
        return False

    def _build_table_col_strategies(
        self,
        connection: str,
        base_table_schemas: Mapping[str, Sequence[str]],
    ) -> dict[str, dict[str, dict[str, Any]]]:
        result: dict[str, dict[str, dict[str, Any]]] = {}
        for tname in base_table_schemas:
            rules = self._matching_table_rules(connection, tname)
            if not rules:
                continue
            col_map = result.setdefault(tname.lower(), {})
            for rule in rules:
                col_kinds = (
                    rule.get("column_kinds", {})
                    if isinstance(rule, Mapping)
                    else getattr(rule, "column_kinds", {})
                )
                if isinstance(col_kinds, Mapping):
                    for cname, raw_kind in col_kinds.items():
                        kind = str(raw_kind or "SENSITIVE").strip().upper()
                        col_map[str(cname).strip().lower()] = {
                            "kind": kind,
                            "strategy": "range" if kind == "AMOUNT" else ("remark" if kind == "REMARK" else "pseudonym"),
                            "detector": f"table_rule:{tname}:{cname}",
                        }
                masked_cols = (
                    rule.get("masked_columns", [])
                    if isinstance(rule, Mapping)
                    else getattr(rule, "masked_columns", [])
                )
                for cname in (masked_cols or []):
                    ckey = str(cname).strip().lower()
                    if ckey and ckey not in col_map:
                        auto_kind = detect_sensitive_column_kind(str(cname)) or "SENSITIVE"
                        col_map[ckey] = {
                            "kind": auto_kind,
                            "strategy": "range" if auto_kind == "AMOUNT" else "pseudonym",
                            "detector": f"table_rule:{tname}:{cname}",
                        }
        return result

    def _is_term_allowed(self, term: str) -> bool:
        if self._masking_rules_cfg is not None and term in self._masking_rules_cfg.allowlist:
            return True
        allowed_terms = self._masking_rules_dict.get("allow") or self._masking_rules_dict.get("allowlist") or []
        if term in allowed_terms:
            return True
        if self._state is not None:
            allow_fn = getattr(self._state, "is_term_allowed", None)
            if callable(allow_fn) and allow_fn(term):
                return True
        return False

    def _collect_allowed_terms(self) -> list[str]:
        terms: list[str] = []
        if self._masking_rules_cfg is not None:
            terms.extend(self._masking_rules_cfg.allowlist)
        raw_allow = self._masking_rules_dict.get("allow") or self._masking_rules_dict.get("allowlist") or []
        terms.extend(str(t) for t in raw_allow if t)
        if self._state is not None:
            list_fn = getattr(self._state, "list_allowed_terms", None)
            if callable(list_fn):
                terms.extend(str(t) for t in list_fn())
        return terms

    def _mask_free_text(self, text: str) -> tuple[str, list[dict[str, Any]]]:
        if not text:
            return text, []

        if self._masking_pipeline is not None:
            mask_fn = getattr(self._masking_pipeline, "mask_text", None) or getattr(self._masking_pipeline, "mask", None)
            if callable(mask_fn):
                allowed_terms = self._collect_allowed_terms()
                try:
                    res = mask_fn(text, allowlist=allowed_terms, require_guard=False)
                except TypeError:
                    res = mask_fn(text)
                if isinstance(res, dict):
                    return str(res.get("masked", text)), list(res.get("hits", []))
                if hasattr(res, "masked"):
                    hits = getattr(res, "hits", None) or getattr(res, "spans", None) or []
                    return str(res.masked), list(hits)

        masked = text
        hits: list[dict[str, Any]] = []
        id_matches = [
            m
            for m in scan_static_and_amount_rules(masked)
            if m.kind == "IDENTIFIER" and not self._is_term_allowed(m.value)
        ]
        if id_matches:
            id_matches.sort(key=lambda m: (m.start, -(m.end - m.start)))
            out_parts: list[str] = []
            pos = 0
            for m in id_matches:
                if m.start < pos:
                    continue
                out_parts.append(masked[pos : m.start])
                tok = self._tokenize("IDENTIFIER", m.value)
                out_parts.append(tok)
                hits.append({"kind": "IDENTIFIER", "token": tok, "detector": m.detector})
                pos = m.end
            out_parts.append(masked[pos:])
            masked = "".join(out_parts)

        for kind, pattern in _FALLBACK_TEXT_PATTERNS:
            def _repl(match: re.Match[str], _kind: str = kind) -> str:
                if _kind == "SECRET" and match.lastindex:
                    secret_val = match.group(1)
                    if self._is_term_allowed(secret_val):
                        return match.group(0)
                    tok = self._tokenize(_kind, secret_val)
                    hits.append({"kind": _kind, "token": tok, "detector": "static_rule"})
                    return match.group(0)[: match.start(1) - match.start(0)] + tok
                raw = match.group(0)
                if self._is_term_allowed(raw):
                    return raw
                tok = self._tokenize(_kind, raw)
                hits.append({"kind": _kind, "token": tok, "detector": "static_rule"})
                return tok

            masked = pattern.sub(_repl, masked)
        return masked, hits

    def _persist_audit_record(self, record: AuditRecord) -> str:
        if self._audit_store is not None and isinstance(self._audit_store, AuditStore):
            created = self._audit_store.create_record(record)
            return created.record_id
        if self._audit_store is not None:
            create_fn = getattr(self._audit_store, "create_record", None)
            if callable(create_fn):
                created = create_fn(record)
                return getattr(created, "record_id", record.record_id)
        return record.record_id

    # ------------------------------------------------------------------
    # Tool 1: db_schema
    # ------------------------------------------------------------------
    def db_schema(self, connection: str, table: str | None = None) -> dict[str, Any]:
        return self._read_schema(self._get_config(connection), table)

    def schema_and_write_target(self, connection: str, table: str | None = None) -> tuple[dict[str, Any], str]:
        """The schema of a connection and its write-target fingerprint, from one look at its configuration.

        xlsx_run_pipeline checks rows against the first and freezes the second on the staging. Looked up apart,
        a connection saved from the panel in between pairs one configuration's schema with another's target,
        and rows checked against the first would commit to the second.
        """
        cfg = self._get_config(connection)
        if table is not None:
            _validate_identifier(table, "table")
        # First: a connection that is no write target is refused before anything is opened for it.
        fingerprint = write_target_fingerprint(cfg)
        return self._read_schema(cfg, table), fingerprint

    def _read_schema(self, cfg: ConnectionConfig, table: str | None) -> dict[str, Any]:
        if table is not None:
            _validate_identifier(table, "table")
        conn = self._connect_readonly(cfg)
        try:
            if cfg.dialect == "mysql":
                tables = self._schema_mysql(conn, table)
            elif cfg.dialect == "postgresql":
                tables = self._schema_postgres(conn, cfg.schema or "public", table)
            elif cfg.dialect == "sqlite":
                tables = self._schema_sqlite(conn, table)
            else:
                raise DbServiceError(f"Unsupported dialect: {cfg.dialect}")
            return {
                "connection": cfg.name,
                "dialect": cfg.dialect,
                "tables": tables,
            }
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

    def _schema_mysql(self, conn: Any, table: str | None) -> list[dict[str, Any]]:
        tables: list[dict[str, Any]] = []
        with conn.cursor() as cur:
            if table:
                cur.execute(
                    "SELECT TABLE_NAME, ENGINE, COALESCE(TABLE_ROWS, 0), COALESCE(TABLE_COMMENT, '') "
                    "FROM INFORMATION_SCHEMA.TABLES "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY TABLE_NAME",
                    (table,),
                )
            else:
                cur.execute(
                    "SELECT TABLE_NAME, ENGINE, COALESCE(TABLE_ROWS, 0), COALESCE(TABLE_COMMENT, '') "
                    "FROM INFORMATION_SCHEMA.TABLES "
                    "WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME"
                )
            table_rows = cur.fetchall()

            for tbl_name, engine, est_rows, tbl_comment in table_rows:
                cur.execute(
                    "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_KEY, EXTRA, COALESCE(COLUMN_COMMENT, '') "
                    "FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION",
                    (tbl_name,),
                )
                columns = [
                    {
                        "name": col_name,
                        "type": col_type,
                        "nullable": is_null == "YES",
                        "default": _serialize_cell(col_def),
                        "primaryKey": col_key == "PRI",
                        "extra": extra or "",
                        "comment": col_comment or "",
                    }
                    for col_name, col_type, is_null, col_def, col_key, extra, col_comment in cur.fetchall()
                ]

                cur.execute(
                    "SELECT INDEX_NAME, NON_UNIQUE, COLUMN_NAME "
                    "FROM INFORMATION_SCHEMA.STATISTICS "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s "
                    "ORDER BY INDEX_NAME, SEQ_IN_INDEX",
                    (tbl_name,),
                )
                idx_map: dict[str, dict[str, Any]] = {}
                for idx_name, non_unique, col_name in cur.fetchall():
                    entry = idx_map.setdefault(
                        idx_name,
                        {
                            "name": idx_name,
                            "columns": [],
                            "unique": non_unique == 0,
                            "primary": idx_name == "PRIMARY",
                        },
                    )
                    entry["columns"].append(col_name)

                ddl = ""
                if _SAFE_IDENT_RE.match(tbl_name):
                    cur.execute(f"SHOW CREATE TABLE `{tbl_name}`")
                    ddl_row = cur.fetchone()
                    if ddl_row and len(ddl_row) >= 2:
                        ddl = str(ddl_row[1])

                tables.append(
                    {
                        "name": tbl_name,
                        "engine": engine or "",
                        "estimatedRows": int(est_rows or 0),
                        "comment": tbl_comment or "",
                        "ddl": ddl,
                        "columns": columns,
                        "indexes": list(idx_map.values()),
                    }
                )
        return tables

    def _schema_postgres(self, conn: Any, schema: str, table: str | None) -> list[dict[str, Any]]:
        tables: list[dict[str, Any]] = []
        with conn.cursor() as cur:
            if table:
                cur.execute(
                    "SELECT c.relname, GREATEST(c.reltuples::bigint, 0), COALESCE(obj_description(c.oid, 'pg_class'), '') "
                    "FROM pg_catalog.pg_class c "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v') AND c.relname = %s "
                    "ORDER BY c.relname",
                    (schema, table),
                )
            else:
                cur.execute(
                    "SELECT c.relname, GREATEST(c.reltuples::bigint, 0), COALESCE(obj_description(c.oid, 'pg_class'), '') "
                    "FROM pg_catalog.pg_class c "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v') "
                    "ORDER BY c.relname",
                    (schema,),
                )
            table_rows = cur.fetchall()

            for tbl_name, est_rows, tbl_comment in table_rows:
                cur.execute(
                    "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), "
                    "NOT a.attnotnull, pg_get_expr(ad.adbin, ad.adrelid), "
                    "COALESCE(col_description(a.attrelid, a.attnum), ''), "
                    "EXISTS ("
                    "  SELECT 1 FROM pg_catalog.pg_index i "
                    "  WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY(i.indkey)"
                    ") "
                    "FROM pg_catalog.pg_attribute a "
                    "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum "
                    "WHERE n.nspname = %s AND c.relname = %s AND a.attnum > 0 AND NOT a.attisdropped "
                    "ORDER BY a.attnum",
                    (schema, tbl_name),
                )
                columns = [
                    {
                        "name": col_name,
                        "type": col_type,
                        "nullable": bool(nullable),
                        "default": _serialize_cell(col_def),
                        "primaryKey": bool(is_pk),
                        "comment": col_comment or "",
                    }
                    for col_name, col_type, nullable, col_def, col_comment, is_pk in cur.fetchall()
                ]

                cur.execute(
                    "SELECT i_cls.relname, ix.indisunique, ix.indisprimary, "
                    "ARRAY(SELECT a.attname FROM unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord) "
                    "JOIN pg_catalog.pg_attribute a ON a.attrelid = t_cls.oid AND a.attnum = k.attnum "
                    "ORDER BY k.ord), pg_get_indexdef(ix.indexrelid) "
                    "FROM pg_catalog.pg_index ix "
                    "JOIN pg_catalog.pg_class t_cls ON t_cls.oid = ix.indrelid "
                    "JOIN pg_catalog.pg_class i_cls ON i_cls.oid = ix.indexrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = t_cls.relnamespace "
                    "WHERE n.nspname = %s AND t_cls.relname = %s "
                    "ORDER BY i_cls.relname",
                    (schema, tbl_name),
                )
                indexes = [
                    {
                        "name": idx_name,
                        "columns": list(idx_cols or []),
                        "unique": bool(is_uniq),
                        "primary": bool(is_pk),
                        "definition": idx_def,
                    }
                    for idx_name, is_uniq, is_pk, idx_cols, idx_def in cur.fetchall()
                ]

                col_defs = []
                for c in columns:
                    part = f'  "{c["name"]}" {c["type"]}'
                    if not c["nullable"]:
                        part += " NOT NULL"
                    if c["default"] is not None:
                        part += f" DEFAULT {c['default']}"
                    if c["comment"]:
                        part += f" -- {c['comment']}"
                    col_defs.append(part)
                pk_cols = [f'"{c["name"]}"' for c in columns if c["primaryKey"]]
                if pk_cols:
                    col_defs.append(f"  PRIMARY KEY ({', '.join(pk_cols)})")
                ddl = f'CREATE TABLE "{schema}"."{tbl_name}" (\n' + ",\n".join(col_defs) + "\n);"

                tables.append(
                    {
                        "name": tbl_name,
                        "engine": "PostgreSQL",
                        "estimatedRows": int(est_rows or 0),
                        "comment": tbl_comment or "",
                        "ddl": ddl,
                        "columns": columns,
                        "indexes": indexes,
                    }
                )
        return tables

    def _schema_sqlite(self, conn: sqlite3.Connection, table: str | None) -> list[dict[str, Any]]:
        tables: list[dict[str, Any]] = []
        cur = conn.cursor()
        if table:
            cur.execute(
                "SELECT name, COALESCE(sql, '') FROM sqlite_master "
                "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' AND name = ? ORDER BY name",
                (table,),
            )
        else:
            cur.execute(
                "SELECT name, COALESCE(sql, '') FROM sqlite_master "
                "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        for tbl_name, ddl in cur.fetchall():
            col_comments: dict[str, str] = {}
            for line in ddl.splitlines():
                if "--" in line:
                    code_part, comment_part = line.split("--", 1)
                    m = re.match(r'\s*["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\s+', code_part)
                    if m:
                        col_comments[m.group(1)] = comment_part.strip()

            qname = f'"{tbl_name.replace(chr(34), chr(34) * 2)}"'
            cur.execute(f"PRAGMA table_info({qname})")
            columns = [
                {
                    "name": row[1],
                    "type": row[2] or "TEXT",
                    "nullable": row[3] == 0,
                    "default": _serialize_cell(row[4]),
                    "primaryKey": row[5] > 0,
                    "comment": col_comments.get(row[1], ""),
                }
                for row in cur.fetchall()
            ]

            cur.execute(f"PRAGMA index_list({qname})")
            indexes: list[dict[str, Any]] = []
            for idx_row in cur.fetchall():
                idx_name = idx_row[1]
                is_unique = bool(idx_row[2])
                origin = idx_row[3]
                qidx = f'"{idx_name.replace(chr(34), chr(34) * 2)}"'
                cur.execute(f"PRAGMA index_info({qidx})")
                idx_cols = [r[2] for r in cur.fetchall() if r[2] is not None]
                indexes.append(
                    {
                        "name": idx_name,
                        "columns": idx_cols,
                        "unique": is_unique,
                        "primary": origin == "pk",
                    }
                )

            cur.execute(f"SELECT COUNT(*) FROM {qname}")
            est_rows = int(cur.fetchone()[0])

            tables.append(
                {
                    "name": tbl_name,
                    "engine": "SQLite",
                    "estimatedRows": est_rows,
                    "comment": "",
                    "ddl": ddl,
                    "columns": columns,
                    "indexes": indexes,
                }
            )
        return tables

    # ------------------------------------------------------------------
    # Tool 2: db_browse (opaque browseId only, ZERO capability URL)
    # ------------------------------------------------------------------
    def db_browse(
        self,
        connection: str,
        sql: str,
        max_rows: int = DEFAULT_BROWSE_MAX_ROWS,
        *,
        agent: str = "mcp",
    ) -> dict[str, Any]:
        cfg = self._get_config(connection)
        clean_sql = validate_readonly_sql(sql)
        default_cap = min(cfg.max_rows_browse, HARD_BROWSE_MAX_ROWS)
        capped = min(max(1, int(max_rows or default_cap)), HARD_BROWSE_MAX_ROWS)

        t0 = time.perf_counter()
        conn = self._connect_readonly(cfg)
        base_table_schemas: dict[str, list[str]] = {}
        try:
            base_table_schemas = _probe_base_table_schemas_for_stars(conn, clean_sql, cfg, all_tables=True)
            cur = conn.cursor()
            try:
                cur.execute(clean_sql)
                columns = [desc[0] for desc in (cur.description or [])]
                fetched = cur.fetchmany(capped + 1)
                truncated = len(fetched) > capped
                rows_raw = fetched[:capped]
            except Exception as exc:
                raise DbServiceError(
                    f"Read-only query execution failed: {_sanitize_db_error(exc)}",
                    status_code=400,
                    code="sql_execution_failed",
                ) from exc
            finally:
                cur.close()
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)
        audit_sql = sanitize_sql_for_audit(clean_sql, dialect=cfg.dialect)
        known_base_cols = _collect_known_base_columns(base_table_schemas)
        safe_columns = _sanitize_output_columns(columns, dialect=cfg.dialect, known_base_columns=known_base_cols)
        rows = [[_serialize_cell(v) for v in row] for row in rows_raw]
        browse_id = f"brw_{secrets.token_hex(8)}"
        record_id = f"rec_{secrets.token_hex(8)}"
        if isinstance(self._state, DaemonState):
            self._state.register_browse_view(
                connection=cfg.name,
                sql_summary=audit_sql,
                columns=columns,
                rows=rows,
                duration_ms=float(duration_ms),
                browse_id=browse_id,
                audit_record_id=record_id,
            )
        elif self._state is not None and callable(getattr(self._state, "register_browse_view", None)):
            getattr(self._state, "register_browse_view")(
                connection=cfg.name,
                sql_summary=audit_sql,
                columns=columns,
                rows=rows,
                duration_ms=float(duration_ms),
                browse_id=browse_id,
                audit_record_id=record_id,
            )
        else:
            entry = {
                "browseId": browse_id,
                "connection": cfg.name,
                "dialect": cfg.dialect,
                "sql": audit_sql,
                "columns": columns,
                "rows": rows,
                "rowCount": len(rows),
                "truncated": truncated,
                "durationMs": duration_ms,
                "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            self._browse_views[browse_id] = entry
            self._browse_views.move_to_end(browse_id)
            while len(self._browse_views) > 32:
                self._browse_views.popitem(last=False)

        audit_columns = _sanitize_audit_columns(safe_columns, dialect=cfg.dialect)
        model_payload = {
            "browseId": browse_id,
            "rowCount": len(rows),
            "columns": safe_columns,
            "durationMs": duration_ms,
        }
        self._persist_audit_record(
            AuditRecord(
                record_id=record_id,
                source=_audit_source_for_dialect(cfg.dialect),
                connection_id=cfg.name,
                browse_id=browse_id,
                target_name=f"{cfg.name} · db_browse",
                agent=agent,
                policy_version=self.policy_version,
                tier="L1",
                status="browsed",
                summary=f"db_browse · {len(rows)} 行 · 0 字节出网",
                steps=[
                    FlowStep(step=1, label="只读查库", detail=f"{cfg.name} · {len(rows)} 行", status="done"),
                    FlowStep(step=2, label="全列隔离", detail=f"0 字节原行给模型 · {duration_ms}ms", status="done"),
                    FlowStep(step=3, label="本机登记视图", detail=browse_id, status="done"),
                    FlowStep(step=4, label="仅回不透明 ID", detail=f"{agent} 仅收到行数与列名", status="done"),
                    FlowStep(step=5, label="明文留本机", detail="仅通过鉴权面板查阅", status="done"),
                ],
                metadata={
                    "tool": "db_browse",
                    "dialect": cfg.dialect,
                    "sql": audit_sql,
                    "columns": audit_columns,
                    "row_count": len(rows),
                    "duration_ms": duration_ms,
                    "model_payload": {**model_payload, "columns": audit_columns},
                },
            )
        )

        # Canonical Slice 1 FR-2 whitelist: opaque browseId ONLY (zero URLs).
        return model_payload

    def get_browse_view(self, browse_id: str) -> dict[str, Any] | None:
        if browse_id in self._browse_views:
            self._browse_views.move_to_end(browse_id)
            return self._browse_views[browse_id]
        if self._state is not None:
            getter = getattr(self._state, "get_browse_view", None)
            if callable(getter):
                view = getter(browse_id)
                if isinstance(view, BrowseViewRecord):
                    return {
                        "browseId": view.browse_id,
                        "connection": view.connection,
                        "sql": view.sql_summary,
                        "columns": list(view.columns),
                        "rows": [list(r) for r in view.rows],
                        "rowCount": view.row_count,
                        "durationMs": view.duration_ms,
                        "createdAt": view.created_at,
                    }
                if isinstance(view, Mapping):
                    return dict(view)
        return None

    # ------------------------------------------------------------------
    # Tool 3: db_query_masked (hard cap <= 30 rows, auto-mask sensitive cols)
    # ------------------------------------------------------------------
    def db_query_masked(
        self,
        connection: str,
        sql: str,
        limit: int = MAX_MASKED_QUERY_ROWS,
        *,
        agent: str = "mcp",
    ) -> dict[str, Any]:
        cfg = self._get_config(connection)
        clean_sql = validate_readonly_sql(sql)
        configured_cap = (
            self._masking_rules_cfg.db_query_masked_max_rows
            if self._masking_rules_cfg is not None
            else MAX_MASKED_QUERY_ROWS
        )
        hard_cap = min(configured_cap, MAX_MASKED_QUERY_ROWS)
        effective_limit = min(max(1, int(limit or hard_cap)), hard_cap)

        t0 = time.perf_counter()
        base_table_schemas: dict[str, list[str]] = {}
        table_col_strategies: dict[str, dict[str, dict[str, Any]]] = {}

        def _allow_col(src_tbl: str | None, src_col: str) -> bool:
            return self._is_source_column_allowed(cfg.name, src_tbl, src_col)

        conn = self._connect_readonly(cfg)
        try:
            base_table_schemas = _probe_base_table_schemas_for_stars(conn, clean_sql, cfg, all_tables=True)
            table_col_strategies = self._build_table_col_strategies(cfg.name, base_table_schemas)
            validate_masked_query_predicates(
                clean_sql,
                cfg,
                self._masking_rules_dict,
                base_table_schemas=base_table_schemas,
                table_col_strategies=table_col_strategies,
                allow_column_fn=_allow_col,
            )
            cur = conn.cursor()
            try:
                cur.execute(clean_sql)
                columns = [desc[0] for desc in (cur.description or [])]
                fetched = cur.fetchmany(effective_limit + 1)
                truncated = len(fetched) > effective_limit
                rows_raw = fetched[:effective_limit]
            except Exception as exc:
                raise DbServiceError(
                    f"Read-only query execution failed: {_sanitize_db_error(exc)}",
                    status_code=400,
                    code="sql_execution_failed",
                ) from exc
            finally:
                cur.close()
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)

        known_base_cols = _collect_known_base_columns(base_table_schemas)
        safe_columns = _sanitize_output_columns(columns, dialect=cfg.dialect, known_base_columns=known_base_cols)
        pos_inferred = _infer_positional_strategies_from_sql(
            clean_sql,
            columns,
            cfg,
            self._masking_rules_dict,
            base_table_schemas=base_table_schemas,
            table_col_strategies=table_col_strategies,
            allow_column_fn=_allow_col,
        )

        pos_strategies: list[dict[str, Any] | None] = []
        masked_columns_summary: dict[str, str] = {}
        for idx, (raw_col, display_col) in enumerate(zip(columns, safe_columns)):
            inferred = pos_inferred[idx] if idx < len(pos_inferred) else None
            if inferred is not None and (inferred.get("skip") or inferred.get("allow_skip")):
                pos_strategies.append(None)
                continue
            configured = cfg.masking_columns.get(raw_col) or (
                self._masking_rules_dict.get("columns", {}).get(raw_col)
                if isinstance(self._masking_rules_dict.get("columns"), Mapping)
                else None
            )
            conf_strat: dict[str, Any] | None = None
            if isinstance(configured, Mapping):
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

        masked_rows: list[dict[str, Any]] = []
        hit_summary: dict[str, int] = {}
        detections_by_token: dict[str, dict[str, Any]] = {}
        diff_blocks: list[dict[str, Any]] = []

        for row_idx, raw_row in enumerate(rows_raw):
            out_row: dict[str, Any] = {}
            changed_fields: list[dict[str, Any]] = []
            for col_idx, (display_col, raw_val) in enumerate(zip(safe_columns, raw_row)):
                audit_col = _sanitize_audit_column_name(display_col, dialect=cfg.dialect)
                val = _serialize_cell(raw_val)
                if val is None or val == "":
                    out_row[display_col] = val
                    continue

                strat = pos_strategies[col_idx] if col_idx < len(pos_strategies) else None
                if strat is not None:
                    kind = strat["kind"]
                    plain_str = str(val)
                    if self._is_term_allowed(plain_str):
                        out_row[display_col] = val
                        continue
                    token = self._tokenize(kind, plain_str)
                    masked_val = _bucket_amount(plain_str) if strat["strategy"] == "range" else token
                    out_row[display_col] = masked_val
                    hit_summary[kind] = hit_summary.get(kind, 0) + 1
                    det = detections_by_token.setdefault(
                        token,
                        {
                            "token": token,
                            "category": kind,
                            "detector": strat["detector"],
                            "locations": [],
                            "count": 0,
                        },
                    )
                    det["count"] += 1
                    if len(det["locations"]) < 20:
                        det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                    changed_fields.append({"column": audit_col, "token": token, "masked": masked_val})
                elif isinstance(val, str):
                    masked_text, text_hits = self._mask_free_text(val)
                    out_row[display_col] = masked_text
                    if text_hits:
                        for hit in text_hits:
                            kind = str(hit.get("kind") or "SENSITIVE").upper()
                            token = str(hit.get("token") or "")
                            if not token:
                                continue
                            hit_summary[kind] = hit_summary.get(kind, 0) + 1
                            det = detections_by_token.setdefault(
                                token,
                                {
                                    "token": token,
                                    "category": kind,
                                    "detector": str(hit.get("detector") or hit.get("method") or "static_rule"),
                                    "locations": [],
                                    "count": 0,
                                },
                            )
                            det["count"] += 1
                            if len(det["locations"]) < 20:
                                det["locations"].append({"row": row_idx + 1, "column": audit_col, "column_index": col_idx})
                        first_tok = str(text_hits[0].get("token") or "")
                        changed_fields.append({"column": audit_col, "token": first_tok, "masked": masked_text})
                elif (isinstance(val, int) and not isinstance(val, bool)) or (
                    isinstance(val, float) and val.is_integer() and abs(val) < 1e20
                ):
                    num_str = str(int(val))
                    numeric_kind: str | None = None
                    if _RE_NUMERIC_CN_PHONE.fullmatch(num_str):
                        numeric_kind = "PHONE"
                    elif len(num_str) >= 15 and _luhn_valid(num_str):
                        numeric_kind = "BANK_CARD"
                    if numeric_kind is not None and not self._is_term_allowed(num_str):
                        token = self._tokenize(numeric_kind, num_str)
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
                diff_blocks.append({"row": row_idx + 1, "fields": changed_fields})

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
        record_id = f"rec_{secrets.token_hex(8)}"
        audit_rec = AuditRecord(
            record_id=record_id,
            source=_audit_source_for_dialect(cfg.dialect),
            connection_id=cfg.name,
            target_name=f"{cfg.name} · db_query_masked",
            agent=agent,
            policy_version=self.policy_version,
            tier="L1",
            status="masked",
            summary=f"db_query_masked · {len(masked_rows)} 行 · 脱敏 {total_hits} 处",
            steps=[
                FlowStep(step=1, label="只读查库", detail=f"{cfg.name} · {len(masked_rows)} 行", status="done"),
                FlowStep(
                    step=2,
                    label=f"发现 {len(audit_detections)} 个敏感值",
                    detail=f"自动列识别 + 文本规则 · {duration_ms}ms",
                    status="done",
                ),
                FlowStep(step=3, label=f"脱敏 {total_hits} 处", detail="60-bit 确定性占位 / 区间", status="done"),
                FlowStep(step=4, label="发给模型", detail=f"{agent} · 仅 {len(masked_rows)} 行脱敏样本", status="done"),
                FlowStep(step=5, label="原表留本机", detail="明文仅驻留本机内存", status="done"),
            ],
            total_masked_count=total_hits,
            category_counts=dict(hit_summary),
            detections=audit_detections,
            metadata={
                "tool": "db_query_masked",
                "dialect": cfg.dialect,
                "sql": sanitize_sql_for_audit(clean_sql, dialect=cfg.dialect),
                "columns": _sanitize_audit_columns(safe_columns, dialect=cfg.dialect),
                "masked_columns": {
                    _sanitize_audit_column_name(col, dialect=cfg.dialect): kind
                    for col, kind in masked_columns_summary.items()
                },
                "row_count": len(masked_rows),
                "limit": effective_limit,
                "duration_ms": duration_ms,
                "diff_blocks": diff_blocks,
            },
        )
        record_id = self._persist_audit_record(audit_rec)

        return {
            "connection": cfg.name,
            "columns": safe_columns,
            "rows": masked_rows,
            "rowCount": len(masked_rows),
            "truncated": truncated,
            "maskedColumns": masked_columns_summary,
            "hitSummary": hit_summary,
            "recordId": record_id,
            "durationMs": duration_ms,
        }

    # ------------------------------------------------------------------
    # Tool 4: db_export_xlsx (stream to vault/exports/<export_id>.xlsx, opaque ID only)
    # ------------------------------------------------------------------
    def db_export_xlsx(
        self,
        connection: str,
        sql: str,
        output_name: str,
        sheet_spec: Mapping[str, Any] | None = None,
        *,
        agent: str = "mcp",
    ) -> dict[str, Any]:
        try:
            import openpyxl
        except ImportError as exc:
            raise DbServiceError(
                "openpyxl is required for db_export_xlsx",
                status_code=500,
                code="driver_missing",
            ) from exc

        cfg = self._get_config(connection)
        clean_sql = validate_readonly_sql(sql)
        safe_filename = _sanitize_export_filename(output_name)
        sheet_title = str((sheet_spec or {}).get("sheet_name") or (sheet_spec or {}).get("title") or "Export")[:31]
        sheet_title = re.sub(r"[\[\]:*?/\\]", "_", sheet_title) or "Export"

        self._exports_dir.mkdir(parents=True, exist_ok=True)
        export_id = f"exp_{secrets.token_hex(8)}"
        export_path = self._exports_dir / f"{export_id}.xlsx"

        t0 = time.perf_counter()
        conn = self._connect_readonly(cfg)
        row_count = 0
        columns: list[str] = []
        base_table_schemas: dict[str, list[str]] = {}
        try:
            from openpyxl.cell import WriteOnlyCell

            base_table_schemas = _probe_base_table_schemas_for_stars(conn, clean_sql, cfg, all_tables=True)
            wb = openpyxl.Workbook(write_only=True)
            ws = wb.create_sheet(title=sheet_title)

            def _safe_excel_cell(value: Any) -> Any:
                serialized = _serialize_cell(value)
                if isinstance(serialized, str):
                    cell = WriteOnlyCell(ws, value=serialized)
                    cell.data_type = "s"
                    return cell
                return serialized

            cur = conn.cursor()
            try:
                cur.execute(clean_sql)
                columns = [desc[0] for desc in (cur.description or [])]
                ws.append([_safe_excel_cell(c) for c in columns])
                while True:
                    batch = cur.fetchmany(EXPORT_FETCH_BATCH_SIZE)
                    if not batch:
                        break
                    for row in batch:
                        ws.append([_safe_excel_cell(v) for v in row])
                        row_count += 1
            except Exception as exc:
                raise DbServiceError(
                    f"Read-only export query failed: {_sanitize_db_error(exc)}",
                    status_code=400,
                    code="sql_execution_failed",
                ) from exc
            finally:
                cur.close()
            wb.save(export_path)
            wb.close()
        except Exception:
            if export_path.exists():
                try:
                    export_path.unlink()
                except OSError:
                    pass
            raise
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)
        export_entry = {
            "exportId": export_id,
            "connection": cfg.name,
            "dialect": cfg.dialect,
            "outputName": safe_filename,
            "filePath": str(export_path),
            "rowCount": row_count,
            "columns": columns,
            "durationMs": duration_ms,
            "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        self._exports[export_id] = export_entry
        record_id = f"rec_{secrets.token_hex(8)}"
        if isinstance(self._state, DaemonState):
            self._state.register_export(
                ExportRecord(
                    export_id=export_id,
                    connection=cfg.name,
                    file_path=export_path,
                    download_filename=safe_filename,
                    row_count=row_count,
                    columns=columns,
                    duration_ms=float(duration_ms),
                    audit_record_id=record_id,
                )
            )
        elif self._state is not None:
            reg_fn = getattr(self._state, "register_export", None)
            if callable(reg_fn):
                reg_fn(
                    ExportRecord(
                        export_id=export_id,
                        connection=cfg.name,
                        file_path=export_path,
                        download_filename=safe_filename,
                        row_count=row_count,
                        columns=columns,
                        duration_ms=float(duration_ms),
                        audit_record_id=record_id,
                    )
                )

        known_base_cols = _collect_known_base_columns(base_table_schemas)
        safe_export_columns = _sanitize_output_columns(columns, dialect=cfg.dialect, known_base_columns=known_base_cols)
        audit_export_columns = _sanitize_audit_columns(safe_export_columns, dialect=cfg.dialect)
        model_payload = {
            "ok": True,
            "exportId": export_id,
            "rowCount": row_count,
            "columns": safe_export_columns,
            "durationMs": duration_ms,
        }
        self._persist_audit_record(
            AuditRecord(
                record_id=record_id,
                source=_audit_source_for_dialect(cfg.dialect),
                connection_id=cfg.name,
                export_id=export_id,
                target_name=f"{cfg.name} · {safe_filename}",
                agent=agent,
                policy_version=self.policy_version,
                tier="L1",
                status="export_ready",
                summary=f"db_export_xlsx · {row_count} 行 · 0 字节出网",
                steps=[
                    FlowStep(step=1, label="只读查库", detail=f"{cfg.name} · {row_count} 行", status="done"),
                    FlowStep(step=2, label="全列隔离", detail=f"不进入模型上下文 · {duration_ms}ms", status="done"),
                    FlowStep(step=3, label="本机写表", detail=safe_filename, status="done"),
                    FlowStep(step=4, label="仅回摘要", detail=f"{agent} 只收到行数与列名", status="done"),
                    FlowStep(step=5, label="全端可下载", detail="一次性票据单源流式下载", status="done"),
                ],
                metadata={
                    "tool": "db_export_xlsx",
                    "dialect": cfg.dialect,
                    "sql": sanitize_sql_for_audit(clean_sql, dialect=cfg.dialect),
                    "output_name": safe_filename,
                    "columns": audit_export_columns,
                    "row_count": row_count,
                    "duration_ms": duration_ms,
                    "model_payload": {**model_payload, "columns": audit_export_columns},
                },
            )
        )

        # Canonical Slice 1 FR-2 whitelist: ZERO disk paths, ZERO capability URLs.
        return model_payload

    def get_export_entry(self, export_id: str) -> dict[str, Any] | None:
        if export_id in self._exports:
            return self._exports[export_id]
        if self._state is not None:
            getter = getattr(self._state, "get_export", None)
            if callable(getter):
                rec = getter(export_id)
                if isinstance(rec, ExportRecord):
                    return {
                        "exportId": rec.export_id,
                        "connection": rec.connection,
                        "outputName": rec.download_filename,
                        "filePath": str(rec.file_path),
                        "rowCount": rec.row_count,
                        "columns": list(rec.columns),
                        "durationMs": rec.duration_ms,
                        "createdAt": rec.created_at,
                    }
                if isinstance(rec, Mapping):
                    return dict(rec)
        candidate = self._exports_dir / f"{export_id}.xlsx"
        if re.fullmatch(r"exp_[0-9a-f]+", export_id) and candidate.is_file():
            return {
                "exportId": export_id,
                "outputName": f"{export_id}.xlsx",
                "filePath": str(candidate),
            }
        return None

    # ------------------------------------------------------------------
    # Panel-Direct Atomic Idempotent Commit: approve_and_commit_staging
    # ------------------------------------------------------------------
    def approve_and_commit_staging(
        self,
        staging: Mapping[str, Any] | Any,
        *,
        staging_hash: str,
        client_commit_id: str | None = None,
    ) -> dict[str, Any]:
        """Atomically commit a frozen staging snapshot using write credentials with DB-level idempotency."""
        if staging is None:
            raise StagingNotFoundError("unknown")

        def _get(attr: str, default: Any = None) -> Any:
            if isinstance(staging, Mapping):
                return staging.get(attr, default)
            return getattr(staging, attr, default)

        staging_id = str(_get("staging_id") or _get("stagingId") or "")
        expected_hash = str(_get("staging_hash") or _get("stagingHash") or "")
        target_connection = str(_get("target_connection") or _get("targetConnection") or "")
        target_table = str(_get("target_table") or _get("targetTable") or "")
        write_mode = str(_get("write_mode") or _get("writeMode") or "insert").strip().lower()
        key_columns = list(_get("key_columns") or _get("keyColumns") or [])
        columns = list(_get("columns") or [])
        rows, recomputed_hash = self._load_staging_rows(staging, columns)

        if not staging_id or not expected_hash:
            raise StagingNotFoundError(staging_id or "unknown")

        if not staging_hash or not hmac.compare_digest(staging_hash, expected_hash):
            raise StagingHashMismatchError("staging_hash mismatch: staging snapshot has changed or hash is invalid")

        if recomputed_hash is not None and not hmac.compare_digest(recomputed_hash, expected_hash):
            raise StagingHashMismatchError(
                "staging snapshot content drifted after review; reload diff and re-approve"
            )

        if write_mode not in {"insert", "upsert"}:
            raise DbServiceError(f"Unsupported write_mode: {write_mode!r}", status_code=400, code="invalid_write_mode")

        commit_id = compute_commit_id(staging_id, expected_hash)
        if client_commit_id and not hmac.compare_digest(client_commit_id, commit_id):
            raise StagingHashMismatchError("commit_id does not match deterministic sha256(staging_id:staging_hash)")

        _validate_identifier(target_table, "target_table")
        if not columns and rows and isinstance(rows[0], Mapping):
            columns = list(rows[0].keys())
        for col in columns:
            _validate_identifier(col, "column")
        for kcol in key_columns:
            _validate_identifier(kcol, "key_column")

        cfg = self._get_config(target_connection)
        # Between the staging and its approval the write account may have moved to another database, or the
        # connection may have been deleted and created again elsewhere. Rows reviewed for one target never
        # go to another, so this is checked before any write connection is opened.
        recorded = str(_get("target_fingerprint") or _get("targetFingerprint") or "")
        if not hmac.compare_digest(recorded, write_target_fingerprint(cfg)):
            raise StagingTargetChangedError(staging_id, target_connection)
        conn = self._connect_write(cfg)
        try:
            # 1. Verify MySQL target table uses transactional InnoDB engine.
            if cfg.dialect == "mysql":
                self._assert_mysql_innodb(conn, target_table)

            # 2. Ensure _safe_data_commits idempotency table exists BEFORE the atomic business tx
            #    (DDL triggers implicit commit in MySQL, so it must run outside the business tx).
            self._ensure_idempotency_table(conn, cfg.dialect)

            # 3. Resolve primary key columns automatically for upsert if not specified.
            if write_mode == "upsert" and not key_columns and cfg.dialect in {"mysql", "postgresql", "sqlite"}:
                key_columns = self._discover_primary_key_columns(conn, cfg.dialect, target_table, cfg.schema or "public")

            # Strip DuckDB's internal row_id column only when absent from target table schema.
            if "row_id" in columns and "row_id" not in key_columns and len(columns) > 1:
                target_cols = self._discover_table_columns(conn, cfg.dialect, target_table, cfg.schema or "public")
                if target_cols and "row_id" not in target_cols:
                    columns = [c for c in columns if c != "row_id"]

            # 4. Single atomic transaction: idempotency check + insert idempotency row + all data rows.
            committed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            return self._execute_atomic_commit(
                conn=conn,
                dialect=cfg.dialect,
                staging_id=staging_id,
                staging_hash=expected_hash,
                commit_id=commit_id,
                target_table=target_table,
                write_mode=write_mode,
                columns=columns,
                key_columns=key_columns,
                rows=rows,
                committed_at=committed_at,
            )
        finally:
            conn.close()

    def _load_staging_rows(
        self, staging: Any, columns: list[str]
    ) -> tuple[list[dict[str, Any]], str | None]:
        if isinstance(staging, Mapping):
            raw_rows = staging.get("rows")
            if raw_rows is not None:
                return self._normalize_row_dicts(raw_rows, columns), None
            duckdb_path = staging.get("duckdb_path") or staging.get("duckdbPath")
            staging_table = (
                staging.get("staging_table_name")
                or staging.get("staging_table")
                or staging.get("stagingTable")
            )
        else:
            raw_rows = getattr(staging, "rows", None)
            if raw_rows is not None:
                return self._normalize_row_dicts(raw_rows, columns), None
            duckdb_path = getattr(staging, "duckdb_path", None) or getattr(staging, "duckdbPath", None)
            staging_table = (
                getattr(staging, "staging_table_name", None)
                or getattr(staging, "staging_table", None)
                or getattr(staging, "stagingTable", None)
            )

        if duckdb_path and staging_table:
            import duckdb

            _validate_identifier(str(staging_table), "staging_table")
            dconn = duckdb.connect(str(duckdb_path), read_only=True)
            try:
                rel = dconn.execute(f'SELECT * FROM "{staging_table}"')
                cols = [str(d[0]) for d in (rel.description or [])]
                fetched = rel.fetchall()
                if "row_id" in cols:
                    rid_idx = cols.index("row_id")
                    fetched.sort(key=lambda r: (r[rid_idx] is None, r[rid_idx]))
                recomputed_hash = compute_staging_hash(cols, fetched)
                if not columns:
                    columns.extend(cols)
                return [dict(zip(cols, r)) for r in fetched], recomputed_hash
            finally:
                dconn.close()
        return [], None

    def _normalize_row_dicts(self, raw_rows: Iterable[Any], columns: list[str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in raw_rows:
            if isinstance(row, Mapping):
                out.append(dict(row))
            elif isinstance(row, Sequence):
                out.append(dict(zip(columns, row)))
            else:
                raise CommitExecutionError(f"Unsupported staged row representation: {type(row).__name__}")
        return out

    def _assert_mysql_innodb(self, conn: Any, target_table: str) -> None:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT ENGINE FROM INFORMATION_SCHEMA.TABLES "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s",
                (target_table,),
            )
            row = cur.fetchone()
        if not row:
            raise CommitExecutionError(f"Target MySQL table '{target_table}' does not exist")
        engine = str(row[0] or "")
        if engine.lower() != "innodb":
            raise NonTransactionalEngineError(target_table, engine)

    def _ensure_idempotency_table(self, conn: Any, dialect: str) -> None:
        if dialect == "mysql":
            ddl = (
                f"CREATE TABLE IF NOT EXISTS `{IDEMPOTENCY_TABLE}` ("
                "`id` BIGINT AUTO_INCREMENT PRIMARY KEY, "
                "`staging_id` VARCHAR(128) NOT NULL, "
                "`commit_id` VARCHAR(64) NOT NULL, "
                "`staging_hash` VARCHAR(128) NOT NULL, "
                "`target_table` VARCHAR(255) NOT NULL, "
                "`write_mode` VARCHAR(32) NOT NULL, "
                "`rows_affected` INT NOT NULL, "
                "`committed_at` VARCHAR(64) NOT NULL, "
                "UNIQUE KEY `uq_safe_data_commits_staging_id` (`staging_id`), "
                "UNIQUE KEY `uq_safe_data_commits_commit_id` (`commit_id`)"
                ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
            )
            with conn.cursor() as cur:
                cur.execute(ddl)
            conn.commit()
        elif dialect == "postgresql":
            ddl = (
                f'CREATE TABLE IF NOT EXISTS "{IDEMPOTENCY_TABLE}" ('
                '"id" BIGSERIAL PRIMARY KEY, '
                '"staging_id" TEXT NOT NULL, '
                '"commit_id" TEXT NOT NULL, '
                '"staging_hash" TEXT NOT NULL, '
                '"target_table" TEXT NOT NULL, '
                '"write_mode" TEXT NOT NULL, '
                '"rows_affected" INTEGER NOT NULL, '
                '"committed_at" TEXT NOT NULL, '
                'CONSTRAINT "uq_safe_data_commits_staging_id" UNIQUE ("staging_id"), '
                'CONSTRAINT "uq_safe_data_commits_commit_id" UNIQUE ("commit_id")'
                ")"
            )
            with conn.cursor() as cur:
                cur.execute(ddl)
            conn.commit()
        elif dialect == "sqlite":
            ddl = (
                f'CREATE TABLE IF NOT EXISTS "{IDEMPOTENCY_TABLE}" ('
                '"id" INTEGER PRIMARY KEY AUTOINCREMENT, '
                '"staging_id" TEXT NOT NULL UNIQUE, '
                '"commit_id" TEXT NOT NULL UNIQUE, '
                '"staging_hash" TEXT NOT NULL, '
                '"target_table" TEXT NOT NULL, '
                '"write_mode" TEXT NOT NULL, '
                '"rows_affected" INTEGER NOT NULL, '
                '"committed_at" TEXT NOT NULL'
                ")"
            )
            conn.execute(ddl)

    def _discover_primary_key_columns(self, conn: Any, dialect: str, table: str, schema: str) -> list[str]:
        if dialect == "sqlite":
            qtable = _quote_ident("sqlite", table)
            cur = conn.execute(f"PRAGMA table_info({qtable})")
            pks = [(row[5], row[1]) for row in cur.fetchall() if row[5] > 0]
            pks.sort(key=lambda pair: pair[0])
            return [name for _, name in pks]
        if dialect == "mysql":
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.STATISTICS "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND INDEX_NAME = 'PRIMARY' "
                    "ORDER BY SEQ_IN_INDEX",
                    (table,),
                )
                return [r[0] for r in cur.fetchall()]
        if dialect == "postgresql":
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT a.attname FROM pg_catalog.pg_index i "
                    "JOIN pg_catalog.pg_class c ON c.oid = i.indrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) "
                    "WHERE n.nspname = %s AND c.relname = %s AND i.indisprimary",
                    (schema, table),
                )
                return [r[0] for r in cur.fetchall()]
        return []

    def _discover_table_columns(self, conn: Any, dialect: str, table: str, schema: str) -> set[str]:
        if dialect == "sqlite":
            qtable = _quote_ident("sqlite", table)
            cur = conn.execute(f"PRAGMA table_info({qtable})")
            return {str(row[1]) for row in cur.fetchall()}
        if dialect == "mysql":
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s",
                    (table,),
                )
                return {str(r[0]) for r in cur.fetchall()}
        if dialect == "postgresql":
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT a.attname FROM pg_catalog.pg_attribute a "
                    "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = %s AND c.relname = %s AND a.attnum > 0 AND NOT a.attisdropped",
                    (schema, table),
                )
                return {str(r[0]) for r in cur.fetchall()}
        return set()

    def _fetch_existing_commit(self, conn: Any, dialect: str, staging_id: str) -> dict[str, Any] | None:
        ph = "?" if dialect == "sqlite" else "%s"
        qtbl = _quote_ident(dialect, IDEMPOTENCY_TABLE)
        sql = (
            f"SELECT staging_id, commit_id, staging_hash, target_table, write_mode, rows_affected, committed_at "
            f"FROM {qtbl} WHERE staging_id = {ph}"
        )
        cur = conn.cursor()
        try:
            cur.execute(sql, (staging_id,))
            row = cur.fetchone()
        finally:
            cur.close()
        if not row:
            return None
        return {
            "stagingId": row[0],
            "commitId": row[1],
            "stagingHash": row[2],
            "targetTable": row[3],
            "writeMode": row[4],
            "rowsAffected": int(row[5]),
            "committedAt": row[6],
        }

    def _build_mutation_sql(
        self,
        dialect: str,
        target_table: str,
        columns: list[str],
        write_mode: str,
        key_columns: list[str],
    ) -> str:
        ph = "?" if dialect == "sqlite" else "%s"
        qtable = _quote_ident(dialect, target_table)
        qcols = ", ".join(_quote_ident(dialect, c) for c in columns)
        placeholders = ", ".join(ph for _ in columns)
        base = f"INSERT INTO {qtable} ({qcols}) VALUES ({placeholders})"
        if write_mode == "insert":
            return base

        if dialect == "mysql":
            non_keys = [c for c in columns if c not in key_columns] or columns
            updates = ", ".join(f"{_quote_ident('mysql', c)} = VALUES({_quote_ident('mysql', c)})" for c in non_keys)
            return f"{base} ON DUPLICATE KEY UPDATE {updates}"

        if not key_columns:
            raise CommitExecutionError(
                f"Upsert on {dialect} table '{target_table}' requires key_columns or a primary key"
            )
        qkeys = ", ".join(_quote_ident(dialect, k) for k in key_columns)
        non_keys = [c for c in columns if c not in key_columns]
        if not non_keys:
            return f"{base} ON CONFLICT ({qkeys}) DO NOTHING"
        excluded_prefix = "excluded" if dialect == "sqlite" else "EXCLUDED"
        updates = ", ".join(
            f"{_quote_ident(dialect, c)} = {excluded_prefix}.{_quote_ident(dialect, c)}" for c in non_keys
        )
        return f"{base} ON CONFLICT ({qkeys}) DO UPDATE SET {updates}"

    def _execute_atomic_commit(
        self,
        *,
        conn: Any,
        dialect: str,
        staging_id: str,
        staging_hash: str,
        commit_id: str,
        target_table: str,
        write_mode: str,
        columns: list[str],
        key_columns: list[str],
        rows: list[dict[str, Any]],
        committed_at: str,
    ) -> dict[str, Any]:
        ph = "?" if dialect == "sqlite" else "%s"
        q_idem = _quote_ident(dialect, IDEMPOTENCY_TABLE)
        idem_insert_sql = (
            f"INSERT INTO {q_idem} "
            f"(staging_id, commit_id, staging_hash, target_table, write_mode, rows_affected, committed_at) "
            f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})"
        )

        if dialect == "sqlite":
            conn.execute("BEGIN IMMEDIATE")
        elif dialect == "mysql":
            with conn.cursor() as cur:
                cur.execute("START TRANSACTION")
        elif dialect == "postgresql":
            with conn.cursor() as cur:
                cur.execute("BEGIN")

        try:
            existing = self._fetch_existing_commit(conn, dialect, staging_id)
            if existing is not None:
                if dialect == "sqlite":
                    conn.execute("ROLLBACK")
                else:
                    conn.rollback()
                if not hmac.compare_digest(existing["commitId"], commit_id):
                    raise StagingHashMismatchError(
                        "Staging ID was already committed with a different staging_hash"
                    )
                return {
                    "ok": True,
                    "alreadyCommitted": True,
                    **existing,
                }

            cur = conn.cursor()
            try:
                cur.execute(
                    idem_insert_sql,
                    (staging_id, commit_id, staging_hash, target_table, write_mode, len(rows), committed_at),
                )
            except Exception as exc:
                if dialect == "sqlite":
                    conn.execute("ROLLBACK")
                else:
                    conn.rollback()
                if _is_unique_violation(dialect, exc):
                    existing_after = self._fetch_existing_commit(conn, dialect, staging_id)
                    if existing_after and hmac.compare_digest(existing_after["commitId"], commit_id):
                        return {
                            "ok": True,
                            "alreadyCommitted": True,
                            **existing_after,
                        }
                    raise StagingHashMismatchError(
                        "Idempotency constraint conflict: staging or commit_id already exists with different hash"
                    ) from exc
                raise CommitExecutionError(f"Failed to record idempotency entry: {exc}") from exc

            try:
                if rows:
                    if not columns:
                        raise CommitExecutionError("Staged rows have no target columns")
                    mutation_sql = self._build_mutation_sql(dialect, target_table, columns, write_mode, key_columns)
                    for row_idx, row in enumerate(rows):
                        params = tuple(row.get(col) for col in columns)
                        try:
                            cur.execute(mutation_sql, params)
                        except Exception as row_exc:
                            raise CommitExecutionError(
                                f"Atomic commit rolled back at staged row {row_idx + 1}: {row_exc}"
                            ) from row_exc
            finally:
                cur.close()

            if dialect == "sqlite":
                conn.execute("COMMIT")
            else:
                conn.commit()

            return {
                "ok": True,
                "alreadyCommitted": False,
                "stagingId": staging_id,
                "stagingHash": staging_hash,
                "commitId": commit_id,
                "targetTable": target_table,
                "writeMode": write_mode,
                "rowsAffected": len(rows),
                "committedAt": committed_at,
            }
        except DbServiceError:
            try:
                if dialect == "sqlite":
                    conn.execute("ROLLBACK")
                else:
                    conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                if dialect == "sqlite":
                    conn.execute("ROLLBACK")
                else:
                    conn.rollback()
            except Exception:
                pass
            raise CommitExecutionError(f"Atomic commit failed and was rolled back: {exc}") from exc
