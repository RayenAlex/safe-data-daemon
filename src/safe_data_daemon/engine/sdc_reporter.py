"""Statistical Disclosure Control (SDC) validation error clustering.

Clusters row-level validation failures (non-null, length, type, format,
key conflict) by safe structural pattern signatures and applies Small-Cell
Suppression (default k = 5, enforced k >= 5) so zero raw cell values or
sub-threshold error counts can leak back to P-LLM agents.
"""

from __future__ import annotations

import datetime as _dt
import decimal as _decimal
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

DEFAULT_SDC_K: int = 5
MIN_SDC_K: int = 5

_RE_DATE_SLASH = re.compile(r"^\d{4}/\d{2}/\d{2}$")
_RE_DATE_SLASH_LOOSE = re.compile(r"^\d{4}/\d{1,2}/\d{1,2}$")
_RE_DATE_DASH = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_RE_DATE_DASH_LOOSE = re.compile(r"^\d{4}-\d{1,2}-\d{1,2}$")
_RE_DATE_DOT = re.compile(r"^\d{4}\.\d{1,2}\.\d{1,2}$")
_RE_DATE_CN = re.compile(r"^\d{4}年\d{1,2}月\d{1,2}日$")
_RE_DATE_COMPACT = re.compile(r"^\d{8}$")
_RE_DATE_DMY_SLASH = re.compile(r"^\d{2}/\d{2}/\d{4}$")
_RE_DATE_DMY_DASH = re.compile(r"^\d{2}-\d{2}-\d{4}$")
_RE_DATETIME_SLASH = re.compile(r"^\d{4}/\d{1,2}/\d{1,2}\s+\d{1,2}:\d{2}(?::\d{2})?$")
_RE_DATETIME_ISO = re.compile(
    r"^\d{4}-\d{1,2}-\d{1,2}[T ]\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_RE_CURRENCY_NUM = re.compile(r"^[¥￥$€£]\s*[-+]?[\d,]+(?:\.\d+)?$")
_RE_CN_UNIT_NUM = re.compile(r"^[-+]?[\d,]+(?:\.\d+)?\s*[万亿千百]$")
_RE_COMMA_NUM = re.compile(r"^[-+]?\d{1,3}(?:,\d{3})+(?:\.\d+)?$")
_RE_PERCENT_NUM = re.compile(r"^[-+]?\d+(?:\.\d+)?%$")
_RE_INT_STR = re.compile(r"^[-+]?\d+$")
_RE_FLOAT_STR = re.compile(r"^[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?$")
_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_RE_CN_PHONE = re.compile(r"^(?:\+?86[- ]?)?1[3-9]\d{9}$")
_RE_CN_ID = re.compile(r"^\d{17}[\dXx]$")
_RE_CJK = re.compile(r"[\u4e00-\u9fff]")

_SAFE_SHAPE_PUNCT = frozenset("-/.:,_@+%()")


class ValidationErrorKind(str, Enum):
    """Canonical validation error categories for SDC clustering."""

    NON_NULL = "non_null"
    LENGTH = "length"
    TYPE = "type"
    FORMAT = "format"
    KEY_CONFLICT = "key_conflict"


@dataclass(frozen=True, slots=True)
class ColumnConstraint:
    """Target table constraint definition used during staging validation."""

    name: str
    data_type: str = "VARCHAR"
    nullable: bool = True
    max_length: int | None = None
    format_pattern: str | None = None
    format_name: str | None = None
    primary_key: bool = False
    unique: bool = False


@dataclass(frozen=True, slots=True)
class ValidationErrorEvent:
    """Single row-level validation failure prior to SDC aggregation.

    ``raw_value`` is inspected solely to derive a structural pattern signature
    and is NEVER serialized or retained in any SDC output.
    """

    column: str
    kind: ValidationErrorKind | str
    code: str
    pattern: str | None = None
    raw_value: Any = None
    max_length: int | None = None
    expected_type: str | None = None


@dataclass(frozen=True, slots=True)
class SdcErrorCluster:
    """Privacy-preserving validation error cluster safe to return to P-LLM."""

    column: str
    kind: str
    code: str
    pattern: str
    count: int | None
    count_display: str
    suppressed: bool
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "column": self.column,
            "kind": self.kind,
            "code": self.code,
            "pattern": self.pattern,
            "count": self.count,
            "countDisplay": self.count_display,
            "suppressed": self.suppressed,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class SdcReport:
    """Aggregated SDC validation summary with small-cell suppression applied."""

    k_threshold: int
    clusters: tuple[SdcErrorCluster, ...]
    has_errors: bool
    suppressed_cluster_count: int
    total_error_count_display: str

    def to_mcp_clusters(self) -> list[dict[str, Any]]:
        return [cluster.to_dict() for cluster in self.clusters]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kThreshold": self.k_threshold,
            "hasErrors": self.has_errors,
            "suppressedClusterCount": self.suppressed_cluster_count,
            "totalErrorCountDisplay": self.total_error_count_display,
            "clusters": self.to_mcp_clusters(),
        }


def _length_bucket(length: int) -> str:
    if length <= 0:
        return "0"
    if length <= 10:
        return "1-10"
    if length <= 20:
        return "11-20"
    if length <= 50:
        return "21-50"
    if length <= 200:
        return "51-200"
    if length <= 1000:
        return "201-1000"
    return "1000+"


def _classify_string_format(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return "EMPTY_STRING" if text == "" else "WHITESPACE_ONLY"

    if _RE_DATE_SLASH.match(stripped):
        return "YYYY/MM/DD"
    if _RE_DATE_SLASH_LOOSE.match(stripped):
        return "YYYY/M/D"
    if _RE_DATE_DASH.match(stripped):
        return "YYYY-MM-DD"
    if _RE_DATE_DASH_LOOSE.match(stripped):
        return "YYYY-M-D"
    if _RE_DATE_DOT.match(stripped):
        return "YYYY.M.D"
    if _RE_DATE_CN.match(stripped):
        return "YYYY年M月D日"
    if _RE_DATE_COMPACT.match(stripped):
        return "YYYYMMDD"
    if _RE_DATE_DMY_SLASH.match(stripped):
        return "DD/MM/YYYY"
    if _RE_DATE_DMY_DASH.match(stripped):
        return "DD-MM-YYYY"
    if _RE_DATETIME_SLASH.match(stripped):
        return "YYYY/M/D HH:MM(:SS)"
    if _RE_DATETIME_ISO.match(stripped):
        return "ISO_DATETIME"
    if _RE_CURRENCY_NUM.match(stripped):
        return "CURRENCY_NUMBER"
    if _RE_CN_UNIT_NUM.match(stripped):
        return "NUMBER_WITH_CN_UNIT"
    if _RE_COMMA_NUM.match(stripped):
        return "COMMA_NUMBER"
    if _RE_PERCENT_NUM.match(stripped):
        return "PERCENT_NUMBER"
    if _RE_INT_STR.match(stripped):
        return f"DIGITS(len:{_length_bucket(len(stripped))})"
    if _RE_FLOAT_STR.match(stripped):
        return f"DECIMAL(len:{_length_bucket(len(stripped))})"

    cjk_count = len(_RE_CJK.findall(stripped))
    if len(stripped) > 24 or cjk_count > 2:
        has_ascii_alpha = any("a" <= ch.lower() <= "z" for ch in stripped)
        has_digits = any(ch.isdigit() for ch in stripped)
        if cjk_count > 0 and (has_ascii_alpha or has_digits):
            return f"MIXED_CJK_TEXT(len:{_length_bucket(len(stripped))})"
        if cjk_count > 0:
            return f"CJK_TEXT(len:{_length_bucket(len(stripped))})"
        if has_ascii_alpha and has_digits:
            return f"ALPHANUM_TEXT(len:{_length_bucket(len(stripped))})"
        if has_ascii_alpha:
            return f"ASCII_TEXT(len:{_length_bucket(len(stripped))})"
        return f"OTHER_TEXT(len:{_length_bucket(len(stripped))})"

    # Short non-free-text format signature with zero original characters preserved.
    shape_chars: list[str] = []
    for ch in stripped:
        if ch.isdigit():
            shape_chars.append("9")
        elif "A" <= ch <= "Z":
            shape_chars.append("A")
        elif "a" <= ch <= "z":
            shape_chars.append("a")
        elif "\u4e00" <= ch <= "\u9fff":
            shape_chars.append("X")
        elif ch.isspace():
            shape_chars.append(" ")
        elif ch in _SAFE_SHAPE_PUNCT:
            shape_chars.append(ch)
        else:
            shape_chars.append("?")
    return "".join(shape_chars)


def _classify_observed_type(raw_value: Any) -> str:
    if raw_value is None:
        return "NULL"
    if isinstance(raw_value, bool):
        return "BOOLEAN"
    if isinstance(raw_value, int):
        return "INTEGER"
    if isinstance(raw_value, float):
        return "NAN" if math.isnan(raw_value) else "FLOAT"
    if isinstance(raw_value, _decimal.Decimal):
        return "DECIMAL"
    if isinstance(raw_value, _dt.datetime):
        return "DATETIME"
    if isinstance(raw_value, _dt.date):
        return "DATE"
    if isinstance(raw_value, _dt.time):
        return "TIME"
    if isinstance(raw_value, (bytes, bytearray)):
        return "BYTES"
    if isinstance(raw_value, str):
        return _classify_string_format(raw_value)
    return type(raw_value).__name__.upper()


def extract_pattern_signature(
    raw_value: Any,
    *,
    kind: ValidationErrorKind | str,
    max_length: int | None = None,
    expected_type: str | None = None,
) -> str:
    """Derive a safe structural pattern signature containing zero raw values."""
    normalized_kind = kind.value if isinstance(kind, ValidationErrorKind) else str(kind).lower()

    if normalized_kind == ValidationErrorKind.NON_NULL.value:
        if raw_value is None:
            return "NULL"
        if isinstance(raw_value, str) and raw_value == "":
            return "EMPTY_STRING"
        if isinstance(raw_value, str) and raw_value.strip() == "":
            return "WHITESPACE_ONLY"
        return "MISSING_VALUE"

    if normalized_kind == ValidationErrorKind.LENGTH.value:
        length = len(str(raw_value)) if raw_value is not None else 0
        bucket = _length_bucket(length)
        if max_length is not None:
            return f"len>{max_length} (bucket:{bucket})"
        return f"len_bucket:{bucket}"

    if normalized_kind == ValidationErrorKind.KEY_CONFLICT.value:
        return "KEY_CONFLICT"

    if normalized_kind == ValidationErrorKind.TYPE.value:
        observed = _classify_observed_type(raw_value)
        if expected_type:
            return f"observed={observed}, expected={expected_type.upper()}"
        return f"observed={observed}"

    # FORMAT or fallback
    if isinstance(raw_value, str):
        return _classify_string_format(raw_value)
    return _classify_observed_type(raw_value)


def _normalize_kind(kind: ValidationErrorKind | str) -> str:
    if isinstance(kind, ValidationErrorKind):
        return kind.value
    lowered = str(kind).strip().lower()
    valid = {member.value for member in ValidationErrorKind}
    if lowered in valid:
        return lowered
    raise ValueError(f"Unsupported validation error kind: {kind!r}")


class SdcReporter:
    """Clusters validation failures with Small-Cell Suppression (k >= 5)."""

    def __init__(self, *, k: int = DEFAULT_SDC_K) -> None:
        if k < MIN_SDC_K:
            raise ValueError(
                f"SDC small-cell threshold k must be >= {MIN_SDC_K}, got {k}"
            )
        self.k = k

    def summarize(self, events: Iterable[ValidationErrorEvent]) -> SdcReport:
        grouped: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
        total_events = 0

        for event in events:
            total_events += 1
            kind_str = _normalize_kind(event.kind)
            pattern = (
                event.pattern
                if event.pattern is not None
                else extract_pattern_signature(
                    event.raw_value,
                    kind=kind_str,
                    max_length=event.max_length,
                    expected_type=event.expected_type,
                )
            )
            grouped[(event.column, kind_str, event.code)][pattern] += 1

        clusters: list[SdcErrorCluster] = []
        suppressed_cluster_count = 0
        unsuppressed_total = 0
        hidden_subthreshold_total = 0

        for (column, kind_str, code), pattern_counts in sorted(grouped.items()):
            sub_threshold_sum = 0
            for pattern, count in sorted(
                pattern_counts.items(), key=lambda item: (-item[1], item[0])
            ):
                if count >= self.k:
                    unsuppressed_total += count
                    count_display = f"{count} rows"
                    clusters.append(
                        SdcErrorCluster(
                            column=column,
                            kind=kind_str,
                            code=code,
                            pattern=pattern,
                            count=count,
                            count_display=count_display,
                            suppressed=False,
                            message=f'{code}: {count} rows, pattern="{pattern}"',
                        )
                    )
                else:
                    sub_threshold_sum += count

            if sub_threshold_sum > 0:
                suppressed_cluster_count += 1
                if sub_threshold_sum < self.k:
                    hidden_subthreshold_total += sub_threshold_sum
                    count_display = f"<{self.k} rows (suppressed)"
                    clusters.append(
                        SdcErrorCluster(
                            column=column,
                            kind=kind_str,
                            code=code,
                            pattern="<suppressed>",
                            count=None,
                            count_display=count_display,
                            suppressed=True,
                            message=f"{code}: {count_display}",
                        )
                    )
                else:
                    unsuppressed_total += sub_threshold_sum
                    count_display = (
                        f"{sub_threshold_sum} rows (<{self.k} per pattern, suppressed)"
                    )
                    clusters.append(
                        SdcErrorCluster(
                            column=column,
                            kind=kind_str,
                            code=code,
                            pattern="<suppressed>",
                            count=sub_threshold_sum,
                            count_display=count_display,
                            suppressed=True,
                            message=f"{code}: {count_display}",
                        )
                    )

        # Prevent differencing attacks on the aggregate error count when
        # suppressed buckets have a hidden total below k.
        if total_events == 0:
            total_display = "0 rows"
        elif hidden_subthreshold_total == 0:
            total_display = f"{total_events} rows"
        elif unsuppressed_total == 0:
            total_display = f"<{self.k} rows (suppressed)"
        else:
            total_display = (
                f"{unsuppressed_total}+ rows (additional <{self.k} suppressed)"
            )

        return SdcReport(
            k_threshold=self.k,
            clusters=tuple(clusters),
            has_errors=total_events > 0,
            suppressed_cluster_count=suppressed_cluster_count,
            total_error_count_display=total_display,
        )


def cluster_validation_errors(
    events: Iterable[ValidationErrorEvent],
    *,
    k: int = DEFAULT_SDC_K,
) -> SdcReport:
    """Convenience wrapper around :class:`SdcReporter`."""
    return SdcReporter(k=k).summarize(events)


def _is_valid_type(value: Any, normalized_type: str) -> tuple[bool, str]:
    """Return ``(ok, error_code)`` for a non-null value against SQL type."""
    if normalized_type in {"VARCHAR", "TEXT", "STRING", "CHAR", "NVARCHAR"}:
        return True, ""

    if normalized_type in {"INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT"}:
        if isinstance(value, bool):
            return False, "INVALID_TYPE"
        if isinstance(value, int):
            return True, ""
        if isinstance(value, str) and _RE_INT_STR.match(value.strip()):
            return True, ""
        return False, "INVALID_TYPE"

    if normalized_type in {"FLOAT", "DOUBLE", "REAL", "DECIMAL", "NUMERIC"}:
        if isinstance(value, bool):
            return False, "INVALID_TYPE"
        if isinstance(value, (int, float, _decimal.Decimal)):
            if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
                return False, "INVALID_TYPE"
            return True, ""
        if isinstance(value, str):
            stripped = value.strip()
            if _RE_INT_STR.match(stripped) or _RE_FLOAT_STR.match(stripped):
                return True, ""
        return False, "INVALID_TYPE"

    if normalized_type in {"BOOL", "BOOLEAN"}:
        if isinstance(value, bool):
            return True, ""
        if isinstance(value, str) and value.strip().lower() in {
            "true",
            "false",
            "0",
            "1",
        }:
            return True, ""
        return False, "INVALID_TYPE"

    if normalized_type == "DATE":
        if isinstance(value, (_dt.date, _dt.datetime)):
            return True, ""
        if isinstance(value, str):
            stripped = value.strip()
            if _RE_DATE_DASH.match(stripped):
                try:
                    _dt.date.fromisoformat(stripped)
                    return True, ""
                except ValueError:
                    return False, "INVALID_DATE_FORMAT"
            return False, "INVALID_DATE_FORMAT"
        return False, "INVALID_TYPE"

    if normalized_type in {"TIMESTAMP", "DATETIME"}:
        if isinstance(value, _dt.datetime):
            return True, ""
        if isinstance(value, str):
            stripped = value.strip()
            if _RE_DATETIME_ISO.match(stripped):
                try:
                    _dt.datetime.fromisoformat(stripped.replace("Z", "+00:00"))
                    return True, ""
                except ValueError:
                    return False, "INVALID_DATETIME_FORMAT"
            return False, "INVALID_DATETIME_FORMAT"
        return False, "INVALID_TYPE"

    return True, ""


def _check_named_or_regex_format(value: Any, format_pattern: str) -> bool:
    text = str(value).strip()
    if format_pattern == "date_iso":
        if not _RE_DATE_DASH.match(text):
            return False
        try:
            _dt.date.fromisoformat(text)
            return True
        except ValueError:
            return False
    if format_pattern == "email":
        return bool(_RE_EMAIL.match(text))
    if format_pattern == "cn_phone":
        return bool(_RE_CN_PHONE.match(text))
    if format_pattern == "cn_id_card":
        return bool(_RE_CN_ID.match(text))
    return bool(re.match(format_pattern, text))


def validate_rows_against_schema(
    columns: Sequence[str],
    rows: Iterable[Sequence[Any] | Mapping[str, Any]],
    constraints: Sequence[ColumnConstraint],
    *,
    k: int = DEFAULT_SDC_K,
    existing_primary_keys: set[tuple[Any, ...]] | None = None,
    write_mode: str = "insert",
) -> SdcReport:
    """Validate staged rows against target constraints and return an SDC report.

    Covers non-null, type, max_length, format, batch duplicate keys, and
    existing-target primary key conflicts without leaking any raw cell value.
    """
    col_index = {name: idx for idx, name in enumerate(columns)}
    pk_cols = [c.name for c in constraints if c.primary_key]
    unique_cols = [c.name for c in constraints if c.unique and not c.primary_key]

    seen_pks: set[tuple[Any, ...]] = set()
    seen_uniques: dict[str, set[Any]] = {name: set() for name in unique_cols}
    events: list[ValidationErrorEvent] = []

    for row in rows:
        def _get(col_name: str) -> Any:
            if isinstance(row, Mapping):
                return row.get(col_name)
            idx = col_index.get(col_name)
            if idx is None or idx >= len(row):
                return None
            return row[idx]

        for constraint in constraints:
            value = _get(constraint.name)
            is_empty = value is None or (isinstance(value, str) and value == "")
            if is_empty:
                if not constraint.nullable:
                    events.append(
                        ValidationErrorEvent(
                            column=constraint.name,
                            kind=ValidationErrorKind.NON_NULL,
                            code="NOT_NULL_VIOLATION",
                            raw_value=value,
                        )
                    )
                continue

            base_type = constraint.data_type.split("(")[0].strip().upper()
            type_ok, type_code = _is_valid_type(value, base_type)
            if not type_ok:
                kind = (
                    ValidationErrorKind.FORMAT
                    if type_code in {"INVALID_DATE_FORMAT", "INVALID_DATETIME_FORMAT"}
                    else ValidationErrorKind.TYPE
                )
                events.append(
                    ValidationErrorEvent(
                        column=constraint.name,
                        kind=kind,
                        code=type_code,
                        raw_value=value,
                        expected_type=base_type,
                    )
                )

            if constraint.max_length is not None:
                text_val = str(value)
                if len(text_val) > constraint.max_length:
                    events.append(
                        ValidationErrorEvent(
                            column=constraint.name,
                            kind=ValidationErrorKind.LENGTH,
                            code="MAX_LENGTH_EXCEEDED",
                            raw_value=text_val,
                            max_length=constraint.max_length,
                        )
                    )

            if constraint.format_pattern is not None:
                if not _check_named_or_regex_format(value, constraint.format_pattern):
                    is_date_fmt = constraint.format_pattern == "date_iso" or (
                        constraint.format_name is not None
                        and "date" in constraint.format_name.lower()
                    )
                    events.append(
                        ValidationErrorEvent(
                            column=constraint.name,
                            kind=ValidationErrorKind.FORMAT,
                            code=(
                                "INVALID_DATE_FORMAT"
                                if is_date_fmt
                                else "INVALID_FORMAT"
                            ),
                            raw_value=value,
                        )
                    )

        if pk_cols:
            pk_tuple = tuple(_get(col) for col in pk_cols)
            if all(v is not None and v != "" for v in pk_tuple):
                pk_label = ",".join(pk_cols)
                if pk_tuple in seen_pks:
                    events.append(
                        ValidationErrorEvent(
                            column=pk_label,
                            kind=ValidationErrorKind.KEY_CONFLICT,
                            code="PRIMARY_KEY_CONFLICT",
                            pattern="DUPLICATE_KEY_IN_BATCH",
                        )
                    )
                else:
                    seen_pks.add(pk_tuple)
                    if (
                        write_mode == "insert"
                        and existing_primary_keys is not None
                        and pk_tuple in existing_primary_keys
                    ):
                        events.append(
                            ValidationErrorEvent(
                                column=pk_label,
                                kind=ValidationErrorKind.KEY_CONFLICT,
                                code="PRIMARY_KEY_CONFLICT",
                                pattern="EXISTING_TARGET_KEY_CONFLICT",
                            )
                        )

        for ucol in unique_cols:
            uval = _get(ucol)
            if uval is not None and uval != "":
                if uval in seen_uniques[ucol]:
                    events.append(
                        ValidationErrorEvent(
                            column=ucol,
                            kind=ValidationErrorKind.KEY_CONFLICT,
                            code="UNIQUE_KEY_CONFLICT",
                            pattern="DUPLICATE_KEY_IN_BATCH",
                        )
                    )
                else:
                    seen_uniques[ucol].add(uval)

    return cluster_validation_errors(events, k=k)
