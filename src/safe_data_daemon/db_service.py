"""Multi-dialect DB service: read-only queries, masked sampling, streaming .xlsx export, and atomic staging commit."""

from __future__ import annotations

import base64
import datetime
import decimal
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import sqlglot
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
    ConnectionsConfig,
    DaemonConfig,
    DatabaseConnectionConfig,
    MaskingRulesConfig,
)
from .engine.duckdb_runner import compute_staging_hash
from .state import BrowseViewRecord, DaemonState, ExportRecord

MAX_MASKED_QUERY_ROWS = 30
DEFAULT_BROWSE_MAX_ROWS = 500
HARD_BROWSE_MAX_ROWS = 5000
EXPORT_FETCH_BATCH_SIZE = 500
IDEMPOTENCY_TABLE = "_safe_data_commits"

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


@dataclass
class _RelationScope:
    columns: list[tuple[str | None, dict[str, Any] | None]]
    by_name: dict[str, dict[str, Any] | None] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.by_name:
            for col_name, strat in self.columns:
                if col_name:
                    self.by_name[col_name.lower()] = strat


def _is_masking_strategy(strat: dict[str, Any] | None) -> bool:
    return isinstance(strat, dict) and not strat.get("skip") and bool(strat.get("kind"))


def _strategy_for_base_column(
    col_name: str,
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any] | None:
    conf = configured_cols_lower.get(col_name.lower())
    if isinstance(conf, Mapping):
        return {
            "kind": str(conf.get("kind") or "SENSITIVE").upper(),
            "strategy": str(conf.get("strategy") or "pseudonym"),
            "detector": f"sql_alias:{col_name}",
        }
    auto_kind = detect_sensitive_column_kind(col_name)
    if auto_kind is not None:
        return {
            "kind": auto_kind,
            "strategy": "range" if auto_kind == "AMOUNT" else "pseudonym",
            "detector": f"sql_alias:{col_name}:{auto_kind}",
        }
    return None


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
    if isinstance(expr_node, sql_exp.Count) and isinstance(expr_node.this, sql_exp.Star):
        return {"skip": True}

    # Walk expression AST without crossing into nested Subquery/Select nodes; analyze those recursively.
    stack: list[sql_exp.Expression] = [expr_node]
    while stack:
        curr = stack.pop()
        if isinstance(curr, sql_exp.Subquery):
            sub_scope = _analyze_sql_ast(curr.this, outer_ctes, configured_cols_lower, base_table_schemas, dialect)
            if sub_scope.columns and _is_masking_strategy(sub_scope.columns[0][1]):
                return sub_scope.columns[0][1]
            continue
        if isinstance(curr, (sql_exp.Select, sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
            sub_scope = _analyze_sql_ast(curr, outer_ctes, configured_cols_lower, base_table_schemas, dialect)
            if sub_scope.columns and _is_masking_strategy(sub_scope.columns[0][1]):
                return sub_scope.columns[0][1]
            continue
        if isinstance(curr, sql_exp.Column):
            tbl = (curr.table or "").lower()
            cname = curr.name
            clow = cname.lower()
            if tbl:
                if tbl in local_sources:
                    st = local_sources[tbl].by_name.get(clow)
                    if _is_masking_strategy(st):
                        return {**st, "detector": f"sql_cte_alias:{cname}"}  # type: ignore[arg-type]
                else:
                    st = _strategy_for_base_column(cname, configured_cols_lower)
                    if st is not None:
                        return st
            else:
                matched_in_source = False
                for src_scope in ordered_sources:
                    if clow in src_scope.by_name:
                        matched_in_source = True
                        st = src_scope.by_name[clow]
                        if _is_masking_strategy(st):
                            return {**st, "detector": f"sql_cte_alias:{cname}"}  # type: ignore[arg-type]
                if not matched_in_source or has_base_tables:
                    st = _strategy_for_base_column(cname, configured_cols_lower)
                    if st is not None:
                        return st
            continue
        for child in curr.iter_expressions():
            stack.append(child)
    return None


def _analyze_sql_ast(
    node: sql_exp.Expression | None,
    outer_ctes: Mapping[str, _RelationScope],
    configured_cols_lower: Mapping[str, Mapping[str, Any]],
    base_table_schemas: Mapping[str, Sequence[str]],
    dialect: str = "postgres",
) -> _RelationScope:
    if node is None:
        return _RelationScope(columns=[])
    if isinstance(node, sql_exp.Subquery):
        return _analyze_sql_ast(node.this, outer_ctes, configured_cols_lower, base_table_schemas, dialect)

    ctes = dict(outer_ctes)
    with_clause = node.args.get("with_")
    if isinstance(with_clause, sql_exp.With):
        for cte in with_clause.expressions:
            if not isinstance(cte, sql_exp.CTE):
                continue
            cte_scope = _analyze_sql_ast(cte.this, ctes, configured_cols_lower, base_table_schemas, dialect)
            alias_cols = [
                c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                for c in (cte.alias_column_names or [])
            ]
            alias_cols = [c for c in alias_cols if c]
            if alias_cols:
                relabeled: list[tuple[str | None, dict[str, Any] | None]] = []
                for idx, (orig_name, strat) in enumerate(cte_scope.columns):
                    col_name = alias_cols[idx] if idx < len(alias_cols) else orig_name
                    relabeled.append((col_name, strat))
                cte_scope = _RelationScope(columns=relabeled)
            cte_alias = (cte.alias or "").lower()
            if cte_alias:
                ctes[cte_alias] = cte_scope

    if isinstance(node, (sql_exp.Union, sql_exp.Intersect, sql_exp.Except)):
        left_scope = _analyze_sql_ast(node.this, ctes, configured_cols_lower, base_table_schemas, dialect)
        right_scope = _analyze_sql_ast(node.expression, ctes, configured_cols_lower, base_table_schemas, dialect)
        max_len = max(len(left_scope.columns), len(right_scope.columns))
        merged: list[tuple[str | None, dict[str, Any] | None]] = []
        for idx in range(max_len):
            l_name, l_st = left_scope.columns[idx] if idx < len(left_scope.columns) else (None, None)
            r_name, r_st = right_scope.columns[idx] if idx < len(right_scope.columns) else (None, None)
            out_name = l_name or r_name
            if _is_masking_strategy(l_st):
                out_st = l_st
            elif _is_masking_strategy(r_st):
                out_st = r_st
            elif isinstance(l_st, dict) and l_st.get("skip") and isinstance(r_st, dict) and r_st.get("skip"):
                out_st = {"skip": True}
            else:
                out_st = None
            merged.append((out_name, out_st))
        return _RelationScope(columns=merged)

    if not isinstance(node, sql_exp.Select):
        return _RelationScope(columns=[])

    local_sources: dict[str, _RelationScope] = {}
    ordered_sources: list[_RelationScope] = []
    star_columns: list[tuple[str | None, dict[str, Any] | None]] = []
    has_base_tables = False

    def _resolve_source_item(item: sql_exp.Expression | None) -> _RelationScope | None:
        nonlocal has_base_tables
        if item is None:
            return None
        if isinstance(item, sql_exp.Subquery):
            sub_scope = _analyze_sql_ast(item.this, ctes, configured_cols_lower, base_table_schemas, dialect)
            sub_alias_cols = [
                c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                for c in (item.alias_column_names or [])
            ]
            sub_alias_cols = [c for c in sub_alias_cols if c]
            if sub_alias_cols:
                sub_scope = _RelationScope(
                    columns=[
                        (
                            sub_alias_cols[idx] if idx < len(sub_alias_cols) else orig_name,
                            strat,
                        )
                        for idx, (orig_name, strat) in enumerate(sub_scope.columns)
                    ]
                )
            alias = (item.alias or "").lower()
            if alias:
                local_sources[alias] = sub_scope
            ordered_sources.append(sub_scope)
            return sub_scope
        if isinstance(item, sql_exp.Table):
            tname = (item.name or "").lower()
            alias = (item.alias or item.name or "").lower()
            if tname in ctes:
                scope = ctes[tname]
                if alias:
                    local_sources[alias] = scope
                ordered_sources.append(scope)
                return scope
            has_base_tables = True
            schema_cols = base_table_schemas.get(tname)
            if schema_cols:
                tbl_alias_cols = [
                    c if isinstance(c, str) else str(getattr(c, "name", "") or "")
                    for c in (item.alias_column_names or [])
                ]
                tbl_alias_cols = [c for c in tbl_alias_cols if c]
                base_scope = _RelationScope(
                    columns=[
                        (
                            tbl_alias_cols[idx] if idx < len(tbl_alias_cols) else cname,
                            _strategy_for_base_column(cname, configured_cols_lower),
                        )
                        for idx, cname in enumerate(schema_cols)
                    ]
                )
                if alias:
                    local_sources[alias] = base_scope
                ordered_sources.append(base_scope)
                return base_scope
        return None

    from_clause = node.args.get("from_")
    if isinstance(from_clause, sql_exp.From):
        from_scope = _resolve_source_item(from_clause.this)
        if from_scope is not None:
            star_columns.extend(from_scope.columns)

    for join in node.args.get("joins") or []:
        if not isinstance(join, sql_exp.Join):
            continue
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
                else {c.lower() for c, _ in star_columns if c}
            )
            # Merge masking strategy from right-side joined columns onto the coalesced left column.
            updated_left: list[tuple[str | None, dict[str, Any] | None]] = []
            for lname, lstrat in star_columns:
                llow = (lname or "").lower()
                if llow in dedup_set and not _is_masking_strategy(lstrat):
                    rstrat = right_scope.by_name.get(llow)
                    if _is_masking_strategy(rstrat):
                        lstrat = rstrat
                updated_left.append((lname, lstrat))
            right_remaining = [
                (rname, rstrat)
                for rname, rstrat in right_scope.columns
                if (rname or "").lower() not in dedup_set
            ]
            if dialect in {"postgres", "postgresql"}:
                if using_names:
                    using_order = {u: idx for idx, u in enumerate(using_names)}
                    coalesced = [
                        item
                        for item in updated_left
                        if (item[0] or "").lower() in using_order
                    ]
                    coalesced.sort(key=lambda item: using_order[(item[0] or "").lower()])
                    left_remaining = [
                        item
                        for item in updated_left
                        if (item[0] or "").lower() not in using_order
                    ]
                else:
                    # PostgreSQL NATURAL JOIN: common columns first in left-table order.
                    right_names = {(rname or "").lower() for rname, _ in right_scope.columns if rname}
                    coalesced = [
                        item
                        for item in updated_left
                        if (item[0] or "").lower() in right_names
                    ]
                    left_remaining = [
                        item
                        for item in updated_left
                        if (item[0] or "").lower() not in right_names
                    ]
                star_columns = coalesced + left_remaining + right_remaining
            elif dialect == "mysql":
                # MySQL 8.4: INNER/LEFT emits coalesced cols first in left-table order (+ left_rem + right_rem);
                # RIGHT JOIN rewrites to t2 LEFT JOIN t1 -> coalesced cols in right-table order (+ right_rem + left_rem).
                left_names = {(lname or "").lower() for lname, _ in updated_left if lname}
                right_names = {(rname or "").lower() for rname, _ in right_scope.columns if rname}
                coalesced_set = set(using_names) if using_names else (left_names & right_names)
                left_remaining = [
                    item
                    for item in updated_left
                    if (item[0] or "").lower() not in coalesced_set
                ]
                if str(join.args.get("side") or "").upper() == "RIGHT":
                    left_by_low = {(lname or "").lower(): lstrat for lname, lstrat in updated_left if lname}
                    coalesced_right: list[tuple[str | None, dict[str, Any] | None]] = []
                    for rname, rstrat in right_scope.columns:
                        rlow = (rname or "").lower()
                        if rlow in coalesced_set:
                            merged_strat = rstrat if _is_masking_strategy(rstrat) else left_by_low.get(rlow)
                            coalesced_right.append((rname, merged_strat))
                    star_columns = coalesced_right + right_remaining + left_remaining
                else:
                    coalesced = [
                        item
                        for item in updated_left
                        if (item[0] or "").lower() in coalesced_set
                    ]
                    star_columns = coalesced + left_remaining + right_remaining
            else:
                # SQLite: preserve left-table order and omit duplicate right-side coalesced columns.
                star_columns = updated_left + right_remaining
        else:
            star_columns.extend(right_scope.columns)

    out_columns: list[tuple[str | None, dict[str, Any] | None]] = []
    for proj in node.expressions:
        if isinstance(proj, sql_exp.Star):
            out_columns.extend(star_columns)
            continue
        if isinstance(proj, sql_exp.Column) and isinstance(proj.this, sql_exp.Star):
            tbl = (proj.table or "").lower()
            if tbl in local_sources:
                out_columns.extend(local_sources[tbl].columns)
            continue
        if isinstance(proj, sql_exp.Alias):
            out_name: str | None = proj.alias or None
            inner = proj.this
        else:
            out_name = proj.alias_or_name or None
            inner = proj
        strat = _expr_strategy(
            inner,
            local_sources=local_sources,
            ordered_sources=ordered_sources,
            has_base_tables=has_base_tables,
            outer_ctes=ctes,
            configured_cols_lower=configured_cols_lower,
            base_table_schemas=base_table_schemas,
            dialect=dialect,
        )
        out_columns.append((out_name, strat))

    return _RelationScope(columns=out_columns)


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
) -> dict[str, list[str]]:
    """When SQL contains SELECT * / t.*, resolve referenced base tables' ordinal column lists via the open read-only conn."""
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
    if ast.find(sql_exp.Star) is None:
        return {}

    cte_names = {
        (cte.alias or "").lower()
        for cte in ast.find_all(sql_exp.CTE)
        if getattr(cte, "alias", None)
    }
    schemas: dict[str, list[str]] = {}
    for tbl in ast.find_all(sql_exp.Table):
        tname = (tbl.name or "").strip()
        if not tname or tname.lower() in cte_names or tname.lower() in schemas:
            continue
        db_name = (tbl.db or "").strip()
        probe_sql = f"SELECT * FROM {_quote_table_for_dialect(db_name, tname, sqlglot_dialect)} WHERE 1 = 0"
        cur = conn.cursor()
        try:
            cur.execute(probe_sql)
            cols = [str(desc[0]) for desc in (cur.description or [])]
            if cols:
                schemas[tname.lower()] = cols
        except Exception:
            continue
        finally:
            cur.close()
    return schemas


def _infer_alias_strategies_from_sql(
    sql: str,
    columns: Sequence[str],
    cfg: Any,
    rules_dict: Mapping[str, Any],
    *,
    base_table_schemas: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Propagate sensitive column strategies across CTEs, subqueries, UNIONs, and aliases via sqlglot AST."""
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

    configured_cols_lower: dict[str, Mapping[str, Any]] = {}
    for k, v in (getattr(cfg, "masking_columns", {}) or {}).items():
        if isinstance(v, Mapping):
            configured_cols_lower[str(k).lower()] = v
    if isinstance(rules_dict.get("columns"), Mapping):
        for k, v in rules_dict["columns"].items():
            if isinstance(v, Mapping):
                configured_cols_lower.setdefault(str(k).lower(), v)

    root_scope = _analyze_sql_ast(
        ast,
        {},
        configured_cols_lower,
        base_table_schemas or {},
        sqlglot_dialect,
    )
    final_inferred: dict[str, dict[str, Any]] = {}
    if len(root_scope.columns) == len(columns):
        for col_name, (_, strat) in zip(columns, root_scope.columns):
            if strat is not None:
                final_inferred[col_name] = strat
    else:
        for col_name in columns:
            strat = root_scope.by_name.get(col_name.lower())
            if strat is not None:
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
            r"(company|corp(?:oration)?|org(?:anization)?|enterprise|customer|client|vendor|supplier|merchant|title|公司|企业|客户|抬头|单位)",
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
            write_dsn = raw.write_dsn
            if raw.dialect == "sqlite" and not write_dsn:
                write_dsn = raw.read_dsn
            read_params = {"ssl": raw.ssl} if raw.ssl is not None else {}
            write_params = {"ssl": raw.ssl} if raw.ssl is not None else {}
            return cls(
                name=raw.name or name,
                dialect=raw.dialect,
                read_dsn=raw.read_dsn,
                write_dsn=write_dsn,
                read_params=read_params,
                write_params=write_params,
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
        if dialect == "sqlite" and not write_dsn and not write_params and read_dsn:
            write_dsn = read_dsn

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
        if pattern.search(column_name):
            return kind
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
        self._connections = parsed

    def register_connection(
        self,
        name: str,
        cfg: Mapping[str, Any] | ConnectionConfig | DatabaseConnectionConfig,
    ) -> ConnectionConfig:
        parsed = ConnectionConfig.from_any(name, cfg)
        self._connections[name] = parsed
        return parsed

    def list_connections(self) -> list[dict[str, Any]]:
        return [
            {
                "name": cfg.name,
                "dialect": cfg.dialect,
                "hasWriteCredential": bool(cfg.write_dsn or cfg.write_params),
            }
            for cfg in self._connections.values()
        ]

    def _get_config(self, connection: str) -> ConnectionConfig:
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
        if not cfg.write_dsn and not cfg.write_params:
            raise WriteCredentialNotConfiguredError(cfg.name)
        if cfg.dialect == "mysql":
            return _open_mysql_connection(cfg.write_dsn, cfg.write_params, timeout=cfg.query_timeout_seconds)
        if cfg.dialect == "postgresql":
            return _open_postgres_connection(cfg.write_dsn, cfg.write_params, timeout=cfg.query_timeout_seconds)
        if cfg.dialect == "sqlite":
            return _open_sqlite_connection(cfg.write_dsn, cfg.write_params, read_only=False)
        raise DbServiceError(f"Unsupported dialect: {cfg.dialect}")

    def _tokenize(self, kind: str, plaintext: str) -> str:
        return self._vault.register(kind, plaintext)

    def reveal_token(self, token: str) -> RevealResult:
        return self._vault.reveal(token)

    def _is_column_allowed(self, connection: str, column: str) -> bool:
        col_lower = column.lower()
        if self._masking_rules_cfg is not None:
            for rule in self._masking_rules_cfg.table_rules.values():
                if any(c.lower() == col_lower for c in rule.allowed_columns):
                    return True
        allowed_cols = self._masking_rules_dict.get("allow_columns") or []
        if any(str(c).lower() == col_lower for c in allowed_cols):
            return True
        if self._state is not None:
            allow_fn = getattr(self._state, "is_column_allowed", None)
            if callable(allow_fn) and allow_fn(connection, column):
                return True
        return False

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
        cfg = self._get_config(connection)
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
        try:
            cur = conn.cursor()
            try:
                cur.execute(clean_sql)
                columns = [desc[0] for desc in (cur.description or [])]
                fetched = cur.fetchmany(capped + 1)
                truncated = len(fetched) > capped
                rows_raw = fetched[:capped]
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

        audit_columns = _sanitize_audit_columns(columns, dialect=cfg.dialect)
        model_payload = {
            "browseId": browse_id,
            "rowCount": len(rows),
            "columns": columns,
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
        conn = self._connect_readonly(cfg)
        try:
            cur = conn.cursor()
            try:
                cur.execute(clean_sql)
                columns = [desc[0] for desc in (cur.description or [])]
                fetched = cur.fetchmany(effective_limit + 1)
                truncated = len(fetched) > effective_limit
                rows_raw = fetched[:effective_limit]
            finally:
                cur.close()
            base_table_schemas = _probe_base_table_schemas_for_stars(conn, clean_sql, cfg)
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

        duration_ms = int((time.perf_counter() - t0) * 1000)

        col_strategies: dict[str, dict[str, Any]] = {}
        alias_strategies = _infer_alias_strategies_from_sql(
            clean_sql,
            columns,
            cfg,
            self._masking_rules_dict,
            base_table_schemas=base_table_schemas,
        )
        for col in columns:
            if self._is_column_allowed(cfg.name, col):
                continue
            if alias_strategies.get(col, {}).get("skip"):
                continue
            configured = cfg.masking_columns.get(col) or (
                self._masking_rules_dict.get("columns", {}).get(col)
                if isinstance(self._masking_rules_dict.get("columns"), Mapping)
                else None
            )
            if isinstance(configured, Mapping):
                col_strategies[col] = {
                    "kind": str(configured.get("kind") or "SENSITIVE").upper(),
                    "strategy": str(configured.get("strategy") or "pseudonym"),
                    "detector": f"configured:{configured.get('strategy') or 'pseudonym'}",
                }
                continue
            auto_kind = detect_sensitive_column_kind(col)
            if auto_kind is not None:
                strategy = "range" if auto_kind == "AMOUNT" else "pseudonym"
                col_strategies[col] = {
                    "kind": auto_kind,
                    "strategy": strategy,
                    "detector": f"auto_column:{auto_kind}",
                }
                continue
            if col in alias_strategies:
                col_strategies[col] = alias_strategies[col]

        masked_rows: list[dict[str, Any]] = []
        hit_summary: dict[str, int] = {}
        detections_by_token: dict[str, dict[str, Any]] = {}
        diff_blocks: list[dict[str, Any]] = []

        for row_idx, raw_row in enumerate(rows_raw):
            out_row: dict[str, Any] = {}
            changed_fields: list[dict[str, Any]] = []
            for col_idx, (col, raw_val) in enumerate(zip(columns, raw_row)):
                audit_col = _sanitize_audit_column_name(col, dialect=cfg.dialect)
                val = _serialize_cell(raw_val)
                if val is None or val == "":
                    out_row[col] = val
                    continue

                strat = col_strategies.get(col)
                if strat is not None:
                    kind = strat["kind"]
                    plain_str = str(val)
                    if self._is_term_allowed(plain_str):
                        out_row[col] = val
                        continue
                    token = self._tokenize(kind, plain_str)
                    masked_val = _bucket_amount(plain_str) if strat["strategy"] == "range" else token
                    out_row[col] = masked_val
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
                    out_row[col] = masked_text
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
                        out_row[col] = token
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
                        out_row[col] = val
                else:
                    out_row[col] = val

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
                "columns": _sanitize_audit_columns(columns, dialect=cfg.dialect),
                "masked_columns": {
                    _sanitize_audit_column_name(col, dialect=cfg.dialect): info["kind"]
                    for col, info in col_strategies.items()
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
            "columns": columns,
            "rows": masked_rows,
            "rowCount": len(masked_rows),
            "truncated": truncated,
            "maskedColumns": {col: info["kind"] for col, info in col_strategies.items()},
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
        try:
            from openpyxl.cell import WriteOnlyCell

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

        audit_export_columns = _sanitize_audit_columns(columns, dialect=cfg.dialect)
        model_payload = {
            "ok": True,
            "exportId": export_id,
            "rowCount": row_count,
            "columns": columns,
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
