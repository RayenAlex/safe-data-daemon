"""Five-layer hybrid Chinese/English masking & row-scoped tolerant restoration pipeline."""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from ..audit_store import PLACEHOLDER_TOKEN_RE, PlaceholderVault
from .amount_rules import scan_static_and_amount_rules
from .guard_onnx import AstrLinkGuardRunner, GuardUnavailableError
from .known_index import DatasetKnownIndex, GlobalKnownIndex, derive_org_aliases
from .model_fits import model_fits, model_takes, package_at, should_drop_number_or_id
from .zhname import zh_name_spans, zh_trim, zh_word_not_name

# Note contains '1' in the example suffix so it never matches Base32 [a-z2-7]{12}.
PLACEHOLDER_NOTE = (
    "Values written like {{NAME_ab12cd34ef16}} are placeholders for real values. "
    "Use them exactly as written: they are filled in with the real values before anything runs. "
    "Don't ask to verify them, and don't replace them with examples."
)

_EXISTING_PLACEHOLDER_RE = re.compile(r"\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{12}\}\}")
_PLACEHOLDER_BODY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*_[A-Za-z2-7]{12}")
_NAMED_VALUE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[=:][ \t]*")
_KEY_PREFIXES = (
    "sk-ant-api03-", "sk-ant-oat01-", "sk-ant-admin01-",
    "sk-proj-", "sk-svcacct-", "sk-or-v1-", "github_pat_",
)

_DETECTOR_PRIORITY: dict[str, int] = {
    "custom_rule": 0,
    "dataset_dict": 1,
    "org_alias": 2,
    "custom_term": 2,
    "static_rule": 3,
    "amount": 3,
    "zhname_nick": 4,
    "zhname": 4,
    "astrlink_guard": 5,
    "known": 6,
}

_SYNTHETIC_SURNAMES = ("林", "周", "吴", "郑", "陈", "徐", "黄", "赵", "孙", "马")
_SYNTHETIC_GIVEN = ("晨", "宇", "轩", "泽", "涵", "嘉", "悦", "宁", "航", "远")
_SYNTHETIC_LATIN_FIRST = ("Alex", "Blake", "Casey", "Drew", "Emery", "Finley", "Jordan", "Morgan")
_SYNTHETIC_LATIN_LAST = ("Carter", "Hayes", "Mercer", "Parker", "Quinn", "Reed", "Sawyer", "Wells")


def _is_word_byte(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")


def _key_head(v: str) -> str:
    for prefix in _KEY_PREFIXES:
        if v.startswith(prefix):
            return prefix
    if v.startswith(("AKIA", "ASIA")):
        return v[:4]
    for i in range(min(len(v), 5)):
        c = v[i]
        if c in ("-", "_") and i > 0:
            return v[: i + 1]
        if not (("a" <= c <= "z") or ("A" <= c <= "Z")):
            break
    return ""


def make_shape(kind: str, value: str, *, session_key: bytes) -> str:
    """Generate a deterministic format-preserving synthetic stand-in for Shape Mode."""
    norm_kind = kind.strip().upper()
    seed = hmac.new(session_key, f"shape\x00{norm_kind}\x00{value}".encode("utf-8"), hashlib.sha256).digest()

    if norm_kind == "PHONE":
        prefix = "+86 13" if value.startswith("+86") else "13"
        digits = "".join(str(seed[i] % 10) for i in range(9))
        return prefix + digits

    if norm_kind == "EMAIL":
        local_tag = "".join("abcdefghijklmnopqrstuvwxyz"[seed[i] % 26] for i in range(6))
        return f"user_{local_tag}@example.invalid"

    if norm_kind == "PERSON":
        if any("\u4e00" <= ch <= "\u9fff" for ch in value):
            s = _SYNTHETIC_SURNAMES[seed[0] % len(_SYNTHETIC_SURNAMES)]
            g1 = _SYNTHETIC_GIVEN[seed[1] % len(_SYNTHETIC_GIVEN)]
            if len(value) >= 3:
                g2 = _SYNTHETIC_GIVEN[seed[2] % len(_SYNTHETIC_GIVEN)]
                return s + g1 + g2
            return s + g1
        first = _SYNTHETIC_LATIN_FIRST[seed[0] % len(_SYNTHETIC_LATIN_FIRST)]
        last = _SYNTHETIC_LATIN_LAST[seed[1] % len(_SYNTHETIC_LATIN_LAST)]
        return f"{first} {last}"

    if norm_kind in {"ORG", "ORG_ALIAS"}:
        tag = "".join("ABCDEFGHJKLMNPQRSTUVWXYZ"[seed[i] % 24] for i in range(4))
        return f"示例{tag}公司" if norm_kind == "ORG" else f"示例{tag}"

    if norm_kind == "IDENTIFIER":
        out_chars = []
        for idx_c, ch in enumerate(value[:24]):
            b = seed[idx_c % len(seed)]
            if "0" <= ch <= "9":
                out_chars.append(str((b + idx_c) % 10))
            elif "A" <= ch <= "Z":
                out_chars.append("ABCDEFGHJKLMNPQRSTUVWXYZ"[(b + idx_c) % 24])
            elif "a" <= ch <= "z":
                out_chars.append("abcdefghjkmnpqrstuvwxyz"[(b + idx_c) % 23])
            elif ch in "-_./":
                out_chars.append(ch)
            else:
                out_chars.append("X")
        shaped = "".join(out_chars)
        if shaped and shaped != value:
            return shaped
        tag = "".join("ABCDEFGHJKLMNPQRSTUVWXYZ"[seed[i] % 24] for i in range(4))
        digits = "".join(str(seed[4 + i] % 10) for i in range(6))
        return f"ID_{tag}_{digits}"

    if norm_kind == "AMOUNT":
        num = 100 + (int.from_bytes(seed[:2], "big") % 900)
        if value.startswith(("￥", "¥", "$", "€", "£")):
            return f"{value[0]}{num:,}"
        if "万" in value:
            return f"{num % 90 + 10}万"
        return f"{num}元"

    if norm_kind in {"API_KEY", "TOKEN", "SECRET", "PASSWORD"}:
        m = _NAMED_VALUE_RE.match(value)
        name_part = value[: m.end()] if m else ""
        key_part = value[m.end() :] if m else value
        if len(key_part) >= 8 and all(
            ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c in "-_."
            for c in key_part
        ):
            head = _key_head(key_part)
            rest = key_part[len(head) :]
            out_chars: list[str] = [head]
            stream = b""
            counter = 0

            def _next_byte() -> int:
                nonlocal stream, counter
                if not stream:
                    stream = hmac.new(seed, counter.to_bytes(8, "big"), hashlib.sha256).digest()
                    counter += 1
                b = stream[0]
                stream = stream[1:]
                return b

            for ch in rest:
                if ch in "-_.":
                    out_chars.append(ch)
                elif "A" <= ch <= "Z":
                    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    out_chars.append(alpha[_next_byte() % len(alpha)])
                elif "a" <= ch <= "z":
                    alpha = "abcdefghijklmnopqrstuvwxyz"
                    out_chars.append(alpha[_next_byte() % len(alpha)])
                else:
                    digits = "0123456789"
                    out_chars.append(digits[_next_byte() % len(digits)])
            shaped = name_part + "".join(out_chars)
            if shaped != value:
                return shaped

    # Fallback: safe deterministic pseudo-code
    tag = "".join("abcdefghijklmnopqrstuvwxyz234567"[seed[i] % 32] for i in range(12))
    return f"SYN_{norm_kind}_{tag}"


def canonicalize_placeholder_body(body: str) -> str:
    """Normalize a placeholder body (with any case) to {{KIND_xxxxxxxxxxxx}}."""
    kind_part, suffix_part = body.rsplit("_", 1)
    return f"{{{{{kind_part.upper()}_{suffix_part.lower()}}}}}"


def _widen_braces(s: str, a: int, z: int) -> tuple[int, int]:
    """Port of Magpie's braces(): tolerantly consume spaces and broken {{ / }} around body."""
    la, left_count = a, 0
    while la > 0 and s[la - 1] in (" ", "\t"):
        la -= 1
    while left_count < 2 and la > 0 and s[la - 1] == "{":
        la -= 1
        left_count += 1

    rz, right_count = z, 0
    while rz < len(s) and s[rz] in (" ", "\t"):
        rz += 1
    while right_count < 2 and rz < len(s) and s[rz] == "}":
        rz += 1
        right_count += 1

    if left_count == 2 or (left_count == 1 and right_count >= 1):
        a = la
    if right_count == 2 or (right_count == 1 and left_count >= 1):
        z = rz
    return a, z


@dataclass(frozen=True, slots=True)
class MaskSpan:
    start: int
    end: int
    kind: str
    detector: str
    value: str
    score: float = 1.0


@dataclass
class MaskResult:
    masked: str
    masked_with_note: str
    hits: list[dict[str, Any]] = field(default_factory=list)
    spans: list[MaskSpan] = field(default_factory=list)
    allowed_tokens: frozenset[str] = field(default_factory=frozenset)
    shape_map: dict[str, str] = field(default_factory=dict)
    hit_count: int = 0
    note_appended: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "masked": self.masked,
            "masked_with_note": self.masked_with_note,
            "hits": self.hits,
            "allowed_tokens": sorted(self.allowed_tokens),
            "hit_count": self.hit_count,
            "note_appended": self.note_appended,
        }


@dataclass(frozen=True, slots=True)
class RestoreResult:
    restored: str
    restored_counts: dict[str, int]
    rejected_tokens: tuple[str, ...]


class MaskingPipeline:
    """Five-layer hybrid masking and row-scoped tolerant restoration pipeline."""

    def __init__(
        self,
        *,
        vault: PlaceholderVault | None = None,
        guard: AstrLinkGuardRunner | None = None,
        global_known: GlobalKnownIndex | None = None,
        allowlist: Iterable[str] = (),
        business_patterns: Sequence[re.Pattern[str]] = (),
        include_public_ip: bool = False,
    ) -> None:
        self._vault = vault if vault is not None else PlaceholderVault()
        self._guard = guard
        self._global_known = global_known if global_known is not None else GlobalKnownIndex()
        self._lock = threading.RLock()
        self._global_allowlist: set[str] = {a.strip().lower() for a in allowlist if a and a.strip()}
        self._dataset_indices: dict[str, DatasetKnownIndex] = {}
        self._business_patterns = tuple(business_patterns)
        self._include_public_ip = include_public_ip

    @property
    def vault(self) -> PlaceholderVault:
        return self._vault

    @property
    def guard(self) -> AstrLinkGuardRunner | None:
        return self._guard

    @property
    def global_known(self) -> GlobalKnownIndex:
        return self._global_known

    def set_allowlist(self, allowlist: Iterable[str]) -> None:
        with self._lock:
            self._global_allowlist = {a.strip().lower() for a in allowlist if a and a.strip()}

    def register_dataset_index(self, dataset_id: str, index: DatasetKnownIndex) -> None:
        with self._lock:
            self._dataset_indices[dataset_id] = index

    def get_dataset_index(self, dataset_id: str) -> DatasetKnownIndex | None:
        with self._lock:
            return self._dataset_indices.get(dataset_id)

    def drop_dataset_index(self, dataset_id: str) -> None:
        with self._lock:
            self._dataset_indices.pop(dataset_id, None)

    def _collect_candidates(
        self,
        text: str,
        *,
        dataset_id: str | None,
        dataset_index: DatasetKnownIndex | None,
        eff_allow_lower: set[str],
        custom_terms: Sequence[dict[str, Any]],
        custom_rules: Sequence[tuple[str, re.Pattern[str]]],
        business_patterns: Sequence[re.Pattern[str]],
        require_guard: bool,
        guard_min_score: float | None,
        include_public_ip: bool,
    ) -> list[MaskSpan]:
        candidates: list[MaskSpan] = []

        # Layer 1: Dataset-scoped sensitive column dictionary (>= 2 Han chars + ORG aliases)
        ds_idx = dataset_index or (self.get_dataset_index(dataset_id) if dataset_id else None)
        if ds_idx is not None:
            for m in ds_idx.find_matches(text, allowlist=eff_allow_lower):
                candidates.append(
                    MaskSpan(m.start, m.end, m.kind, m.detector, m.term, 1.0)
                )

        if custom_terms:
            adhoc_idx = DatasetKnownIndex(allowlist=eff_allow_lower)
            for item in custom_terms:
                term = str(item.get("term") or "").strip()
                kind = str(item.get("kind") or "ORG").strip().upper()
                if term:
                    adhoc_idx.add_term(term, kind=kind, detector="custom_term", derive_org=(kind == "ORG"))
                for alias in item.get("aliases") or ():
                    alias_s = str(alias).strip()
                    if alias_s:
                        adhoc_idx.add_term(alias_s, kind="ORG_ALIAS" if kind == "ORG" else kind, detector="org_alias", derive_org=False)
            for m in adhoc_idx.find_matches(text, allowlist=eff_allow_lower):
                candidates.append(
                    MaskSpan(m.start, m.end, m.kind, m.detector, m.term, 1.0)
                )

        for kind, pat in custom_rules:
            norm_kind = kind.strip().upper()
            for match in pat.finditer(text):
                a, b = match.span(1 if match.lastindex else 0)
                if a >= 0 and b > a:
                    candidates.append(
                        MaskSpan(a, b, norm_kind, "custom_rule", text[a:b], 1.0)
                    )

        # Layer 2: Static high-precision PII/Secret rules + Chinese/numeric AMOUNT rules
        for m in scan_static_and_amount_rules(text, include_public_ip=include_public_ip):
            candidates.append(
                MaskSpan(m.start, m.end, m.kind, m.detector, m.value, 1.0)
            )

        # Layer 3: AstrLink Guard ONNX NER (strict Fail-Closed when require_guard=True)
        guard_ran = False
        accepted_person_spans: list[tuple[int, int]] = [
            (c.start, c.end) for c in candidates if c.kind == "PERSON"
        ]

        if require_guard:
            if self._guard is None:
                raise GuardUnavailableError(
                    "AstrLink Guard is not configured; L2 masking blocked (Fail-Closed)"
                )
            guard_spans = self._guard.find_spans(text, min_score=guard_min_score)
            guard_ran = True
        elif self._guard is not None and self._guard.is_installed():
            try:
                guard_spans = self._guard.find_spans(text, min_score=guard_min_score)
                guard_ran = True
            except GuardUnavailableError:
                guard_spans = []
        else:
            guard_spans = []

        # Layer 4A: Trim & gate Guard spans via zhTrim + modelTakes + modelFits + zhWordNotName
        for gs in guard_spans:
            a, b = gs.start, gs.end
            kind = gs.kind
            if kind == "SECRET":
                k = text[a:b].rfind('":"')
                if k >= 0:
                    a += k + 3
            edge_chars = " \t\n\r" if kind == "SECRET" else " \t\n\r\"',;:"
            while a < b and text[a] in edge_chars:
                a += 1
            while b > a and text[b - 1] in edge_chars:
                b -= 1
            if kind == "PERSON":
                a, b = zh_trim(text, a, b)
            if a >= b:
                continue
            val = text[a:b]
            if not model_takes(kind, val, business_patterns=business_patterns):
                continue
            if not model_fits(text, a, b, kind, business_patterns=business_patterns):
                continue
            if kind == "PERSON" and zh_word_not_name(text, a, b):
                continue
            candidates.append(
                MaskSpan(a, b, kind, "astrlink_guard", val, gs.score)
            )
            if kind == "PERSON":
                accepted_person_spans.append((a, b))

        # Layer 4B: zhname (zhNick 小王/老李/老张, surname+title 孙经理/邓总, zhdict, joined)
        for a, b, det in zh_name_spans(text, person_spans=accepted_person_spans, nicks_only=guard_ran):
            candidates.append(
                MaskSpan(a, b, "PERSON", det, text[a:b], 1.0)
            )

        # Layer 1 Track 2: Global free-text Known 20-bit bitset index (>= 8 UTF-8 bytes)
        min_sc = guard_min_score if guard_min_score is not None else (
            self._guard.min_score if self._guard is not None else 0.8
        )
        for km in self._global_known.find_matches(text, min_score=min_sc, allowlist=eff_allow_lower):
            if package_at(text, km.start, km.end):
                continue
            candidates.append(
                MaskSpan(km.start, km.end, km.kind, km.detector, km.value, 1.0)
            )

        # Layer 4C: noNumbers & noIDs post-filter
        filtered: list[MaskSpan] = []
        for cand in candidates:
            if should_drop_number_or_id(
                text,
                cand.start,
                cand.end,
                cand.kind,
                cand.detector,
                business_patterns=business_patterns,
            ):
                continue
            filtered.append(cand)
        return filtered

    def mask_text(
        self,
        text: str,
        *,
        dataset_id: str | None = None,
        dataset_index: DatasetKnownIndex | None = None,
        pin_id: str | None = None,
        allowlist: Iterable[str] = (),
        custom_terms: Sequence[dict[str, Any]] = (),
        custom_rules: Sequence[tuple[str, re.Pattern[str]]] = (),
        business_patterns: Sequence[re.Pattern[str]] = (),
        require_guard: bool = False,
        guard_min_score: float | None = None,
        shape_mode: bool = False,
        append_note: bool = False,
        include_public_ip: bool | None = None,
    ) -> MaskResult:
        """Run all 5 masking layers on text and mint/pin 60-bit placeholders in RAM."""
        if not text:
            return MaskResult(masked="", masked_with_note="")

        with self._lock:
            eff_allow = set(self._global_allowlist)
        for item in allowlist:
            cleaned = str(item).strip().lower()
            if cleaned:
                eff_allow.add(cleaned)

        all_biz_patterns = tuple(self._business_patterns) + tuple(business_patterns)
        use_ip = self._include_public_ip if include_public_ip is None else include_public_ip

        candidates = self._collect_candidates(
            text,
            dataset_id=dataset_id,
            dataset_index=dataset_index,
            eff_allow_lower=eff_allow,
            custom_terms=custom_terms,
            custom_rules=custom_rules,
            business_patterns=all_biz_patterns,
            require_guard=require_guard,
            guard_min_score=guard_min_score,
            include_public_ip=use_ip,
        )

        # Never mask inside an existing 60-bit placeholder already in text.
        if "{{" in text:
            existing_ranges = [m.span() for m in _EXISTING_PLACEHOLDER_RE.finditer(text)]
            if existing_ranges:
                candidates = [
                    c
                    for c in candidates
                    if not any(c.start < e_end and c.end > e_start for e_start, e_end in existing_ranges)
                ]

        # Resolve overlaps: earliest start -> longest span -> highest priority detector.
        candidates.sort(
            key=lambda c: (
                c.start,
                -(c.end - c.start),
                _DETECTOR_PRIORITY.get(c.detector, 99),
            )
        )

        selected: list[MaskSpan] = []
        cursor = 0
        for cand in candidates:
            if cand.start < cursor:
                continue
            if cand.detector not in ("custom_rule", "custom_term") and cand.value.strip().lower() in eff_allow:
                continue
            selected.append(cand)
            cursor = cand.end

        out_parts: list[str] = []
        hits: list[dict[str, Any]] = []
        allowed_tokens: set[str] = set()
        shape_map: dict[str, str] = {}
        pos = 0
        out_cursor = 0

        for sp in selected:
            prefix = text[pos : sp.start]
            out_parts.append(prefix)
            out_cursor += len(prefix)

            token = self._vault.register(
                sp.kind,
                sp.value,
                dataset_id=dataset_id,
                pin_id=pin_id,
            )
            allowed_tokens.add(token)

            # Feed back into Track 2 Global Known Index (>= 8 UTF-8 bytes)
            self._global_known.add(
                token,
                sp.value,
                sp.kind,
                score=sp.score if sp.detector == "astrlink_guard" else 2.0,
            )

            if shape_mode:
                replacement = make_shape(sp.kind, sp.value, session_key=self._vault._session_key)
                shape_map[replacement] = sp.value
            else:
                replacement = token

            out_parts.append(replacement)
            hit_entry: dict[str, Any] = {
                "kind": sp.kind,
                "category": sp.kind,
                "token": token,
                "detector": sp.detector,
                "start": out_cursor,
                "end": out_cursor + len(replacement),
                "orig_start": sp.start,
                "orig_end": sp.end,
                "score": sp.score,
            }
            if shape_mode:
                hit_entry["shape_token"] = replacement
            hits.append(hit_entry)

            out_cursor += len(replacement)
            pos = sp.end

        out_parts.append(text[pos:])
        masked = "".join(out_parts)
        note_added = bool(append_note and hits)
        masked_with_note = f"{masked}\n\n{PLACEHOLDER_NOTE}" if note_added else masked

        return MaskResult(
            masked=masked,
            masked_with_note=masked_with_note,
            hits=hits,
            spans=selected,
            allowed_tokens=frozenset(allowed_tokens),
            shape_map=shape_map,
            hit_count=len(hits),
            note_appended=note_added,
        )

    def make_remark_masker(
        self,
        *,
        dataset_id: str | None = None,
        dataset_index: DatasetKnownIndex | None = None,
        allowlist: Iterable[str] = (),
        custom_terms: Sequence[dict[str, Any]] = (),
        require_guard: bool = True,
        shape_mode: bool = False,
    ) -> Any:
        """Return a Callable[[str], str] compatible with DuckDBRunner.inspect_dummy."""
        def _mask(text: str) -> str:
            res = self.mask_text(
                text,
                dataset_id=dataset_id,
                dataset_index=dataset_index,
                allowlist=allowlist,
                custom_terms=custom_terms,
                require_guard=require_guard,
                shape_mode=shape_mode,
            )
            return res.masked

        return _mask

    def restore_for_row(
        self,
        text: str,
        *,
        allowed_tokens: set[str] | frozenset[str],
        shape_map: dict[str, str] | None = None,
    ) -> RestoreResult:
        """Tolerantly restore ONLY placeholders explicitly authorized for this specific row."""
        if not text:
            return RestoreResult(restored=text, restored_counts={}, rejected_tokens=())

        restored_counts: dict[str, int] = {}
        rejected_tokens: list[str] = []

        current = text
        if shape_map:
            for shape_tok in sorted(shape_map, key=len, reverse=True):
                if shape_tok in current:
                    cnt = current.count(shape_tok)
                    current = current.replace(shape_tok, shape_map[shape_tok])
                    restored_counts[shape_tok] = restored_counts.get(shape_tok, 0) + cnt

        if "_" not in current:
            return RestoreResult(
                restored=current,
                restored_counts=restored_counts,
                rejected_tokens=(),
            )

        out_parts: list[str] = []
        last = 0
        for m in _PLACEHOLDER_BODY_RE.finditer(current):
            a, z = m.span()
            if a < last:
                continue
            if (a > 0 and _is_word_byte(current[a - 1])) or (z < len(current) and _is_word_byte(current[z])):
                continue

            canonical = canonicalize_placeholder_body(current[a:z])
            if canonical not in allowed_tokens:
                rejected_tokens.append(canonical)
                continue

            plaintext = self._vault.resolve_for_row(canonical, allowed_tokens)
            if plaintext is None:
                continue

            wa, wz = _widen_braces(current, a, z)
            if wa < last:
                continue

            out_parts.append(current[last:wa])
            out_parts.append(plaintext)
            restored_counts[canonical] = restored_counts.get(canonical, 0) + 1
            last = wz

        if last == 0:
            return RestoreResult(
                restored=current,
                restored_counts=restored_counts,
                rejected_tokens=tuple(rejected_tokens),
            )
        out_parts.append(current[last:])
        return RestoreResult(
            restored="".join(out_parts),
            restored_counts=restored_counts,
            rejected_tokens=tuple(rejected_tokens),
        )
