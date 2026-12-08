"""Dual-track Known dictionaries:
1. Dataset-scoped Aho-Corasick index (supports >= 2 Han chars / 6 UTF-8 bytes + ORG alias derivation + zhdict filter).
2. Global free-text Known 20-bit bitset index (>= 8 UTF-8 bytes, ported from Magpie's known.go).
"""

from __future__ import annotations

import re
import threading
from collections import deque
from dataclasses import dataclass
from typing import Iterable, Sequence

from .zhname import has_han, is_common_zh_word, is_han

MIN_KNOWN_BYTES = 8
RULE_FOUND_SCORE = 2.0

_ALNUM_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_DIGITS_BYTES = frozenset(b"0123456789")
_EMAIL_BEFORE_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_EMAIL_AFTER_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_%+")
_IP_BEFORE_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.:")
_IP_AFTER_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:")

_RE_PARENS = re.compile(r"[（(][^）)]{1,20}[）)]")

_ORG_REGION_PREFIXES: tuple[str, ...] = tuple(
    sorted(
        {
            "中国", "中华人民共和国", "北京", "上海", "天津", "重庆", "深圳", "广州", "杭州", "成都",
            "武汉", "南京", "西安", "苏州", "东莞", "佛山", "厦门", "青岛", "宁波", "无锡", "长沙",
            "郑州", "合肥", "福州", "济南", "哈尔滨", "沈阳", "大连", "昆明", "贵阳", "南宁", "海口",
            "太原", "石家庄", "长春", "兰州", "西宁", "银川", "乌鲁木齐", "拉萨", "呼和浩特", "珠海",
            "惠州", "中山", "常州", "南通", "徐州", "温州", "嘉兴", "绍兴", "台州", "金华", "泉州",
            "烟台", "潍坊", "洛阳", "襄阳", "宜昌", "岳阳", "株洲", "赣州", "九江", "芜湖", "咸阳",
            "香港", "澳门", "台湾", "广东", "浙江", "江苏", "山东", "四川", "湖北", "湖南", "河南",
            "河北", "福建", "安徽", "江西", "陕西", "山西", "辽宁", "吉林", "黑龙江", "云南", "贵州",
            "广西", "海南", "甘肃", "青海", "新疆", "西藏", "宁夏", "内蒙古",
        },
        key=len,
        reverse=True,
    )
)

_ORG_LEGAL_SUFFIXES: tuple[str, ...] = tuple(
    sorted(
        {
            "股份有限公司", "有限责任公司", "集团有限公司", "股份合作公司", "有限合伙企业",
            "有限公司", "集团公司", "总公司", "分公司", "子公司", "集团", "股份", "公司",
            "工作室", "研究院", "研究所", "事务所", "中心", "银行", "学院", "大学", "医院",
        },
        key=len,
        reverse=True,
    )
)

_ORG_INDUSTRY_SUFFIXES: tuple[str, ...] = tuple(
    sorted(
        {
            "光电", "科技", "电子", "网络", "信息", "软件", "生物", "医药", "健康", "医疗",
            "金融", "证券", "保险", "地产", "物业", "置业", "物流", "供应链", "餐饮", "酒店",
            "旅游", "教育", "培训", "咨询", "传媒", "文化", "影视", "广告", "汽车", "能源",
            "新能源", "环保", "新材料", "材料", "机械", "装备", "智能", "人工智能", "大数据",
            "数据", "云计算", "数字", "电商", "电子商务", "贸易", "商贸", "实业", "控股",
            "投资", "资本", "基金", "发展", "建设", "工程", "建筑", "设计", "装饰", "通信",
            "通讯", "半导体", "微电子", "芯片", "集成电路", "系统", "技术", "服务", "管理",
            "制造", "精密", "工业", "重工", "化工", "纺织", "服饰", "食品", "农业", "农牧",
        },
        key=len,
        reverse=True,
    )
)

_GENERIC_ORG_WORDS: frozenset[str] = frozenset({
    "中国", "公司", "集团", "科技", "信息", "电子", "网络", "系统", "中心", "管理",
    "服务", "工程", "发展", "建设", "投资", "实业", "控股", "国际", "东方", "南方",
    "北方", "华东", "华南", "华北", "华中", "华夏", "人民", "国家", "有限", "股份",
    "责任", "技术", "软件", "数据", "智能", "商业", "商务", "贸易", "金融", "文化",
    "传媒", "能源", "汽车", "地产", "物业", "物流", "医药", "生物", "半导体", "光电",
    *_ORG_REGION_PREFIXES,
})


def _han_count(text: str) -> int:
    return sum(1 for ch in text if is_han(ch))


def _is_ascii_word_char(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")


def _whole_term_ok(text: str, start: int, end: int) -> bool:
    """Enforce word boundaries for ASCII edges while allowing CJK substring matches."""
    first = text[start]
    last = text[end - 1]
    if _is_ascii_word_char(first) and start > 0 and _is_ascii_word_char(text[start - 1]):
        return False
    if _is_ascii_word_char(last) and end < len(text) and _is_ascii_word_char(text[end]):
        return False
    return True


def derive_org_aliases(
    org_name: str,
    *,
    allowlist: set[str] | frozenset[str] = frozenset(),
) -> list[str]:
    """Derive short ORG aliases (min 2 Han chars / 6 UTF-8 bytes) filtered by zhdict."""
    raw = org_name.strip()
    if not raw or len(raw) < 2:
        return []

    allow_lower = {a.strip().lower() for a in allowlist if a.strip()}
    candidates: list[str] = []

    def _add_candidate(val: str) -> None:
        cleaned = val.strip()
        if cleaned and cleaned != raw and cleaned not in candidates:
            candidates.append(cleaned)

    no_parens = _RE_PARENS.sub("", raw).strip()
    if no_parens and no_parens != raw:
        _add_candidate(no_parens)

    bases = [raw] + ([no_parens] if no_parens and no_parens != raw else [])
    stripped_regions: list[str] = []
    for base in bases:
        stripped_regions.append(base)
        for prefix in _ORG_REGION_PREFIXES:
            if base.startswith(prefix):
                rem = base[len(prefix) :]
                for reg_unit in ("省", "市", "自治区", "特别行政区", "新区", "区", "县"):
                    if rem.startswith(reg_unit):
                        rem = rem[len(reg_unit) :]
                        break
                if len(rem) >= 2:
                    _add_candidate(rem)
                    stripped_regions.append(rem)
                break

    cores: list[str] = []
    for item in stripped_regions:
        cur = item
        changed = True
        while changed:
            changed = False
            for suffix in _ORG_LEGAL_SUFFIXES:
                if cur.endswith(suffix) and len(cur) > len(suffix):
                    cur = cur[: -len(suffix)].strip()
                    _add_candidate(cur)
                    cores.append(cur)
                    changed = True
                    break

    # Strip trailing industry descriptors (e.g. 华星光电 -> 华星) when core >= 2 Han chars remains.
    for core in list(cores):
        cur = core
        for _ in range(2):
            matched_ind = False
            for ind in _ORG_INDUSTRY_SUFFIXES:
                if cur.endswith(ind) and len(cur) - len(ind) >= 2:
                    nxt = cur[: -len(ind)].strip()
                    if _han_count(nxt) >= 2 or (not has_han(nxt) and len(nxt) >= 3):
                        _add_candidate(nxt)
                        cur = nxt
                        matched_ind = True
                        break
            if not matched_ind:
                break

    filtered: list[str] = []
    for cand in candidates:
        if cand.lower() in allow_lower:
            continue
        if cand in _GENERIC_ORG_WORDS:
            continue
        if has_han(cand):
            if _han_count(cand) < 2 and len(cand.encode("utf-8")) < 6:
                continue
            if is_common_zh_word(cand):
                continue
        else:
            if len(cand) < 3:
                continue
        filtered.append(cand)
    return filtered


@dataclass(frozen=True, slots=True)
class DatasetTermMatch:
    start: int
    end: int
    kind: str
    term: str
    detector: str


class _ACNode:
    __slots__ = ("children", "fail", "outputs")

    def __init__(self) -> None:
        self.children: dict[str, _ACNode] = {}
        self.fail: _ACNode | None = None
        self.outputs: list[tuple[str, str, str]] = []  # (term, kind, detector)


class DatasetKnownIndex:
    """Dataset-scoped Aho-Corasick dictionary supporting >= 2 Han chars (6 UTF-8 bytes) & ORG aliases."""

    def __init__(
        self,
        *,
        allowlist: Iterable[str] = (),
    ) -> None:
        self._lock = threading.RLock()
        self._allowlist_lower: set[str] = {a.strip().lower() for a in allowlist if a and a.strip()}
        self._terms: dict[str, tuple[str, str]] = {}  # term -> (kind, detector)
        self._root = _ACNode()
        self._dirty = False

    def set_allowlist(self, allowlist: Iterable[str]) -> None:
        with self._lock:
            self._allowlist_lower = {a.strip().lower() for a in allowlist if a and a.strip()}

    def add_term(
        self,
        term: str,
        kind: str = "SENSITIVE",
        *,
        detector: str = "dataset_dict",
        derive_org: bool = True,
    ) -> None:
        cleaned = term.strip()
        if not cleaned:
            return
        norm_kind = kind.strip().upper() or "SENSITIVE"

        # Enforce minimum 2 Han chars (6 UTF-8 bytes) for CJK; >= 2 chars for ASCII explicit terms.
        if has_han(cleaned):
            if _han_count(cleaned) < 2 and len(cleaned.encode("utf-8")) < 6:
                return
            if norm_kind in {"PERSON", "ORG_ALIAS"} and is_common_zh_word(cleaned):
                return
        elif len(cleaned) < 2:
            return

        with self._lock:
            if cleaned.lower() in self._allowlist_lower:
                return
            existing = self._terms.get(cleaned)
            # Prefer specific primary kinds over derived ORG_ALIAS.
            if existing is None or (existing[1] == "org_alias" and detector != "org_alias"):
                self._terms[cleaned] = (norm_kind, detector)
                self._dirty = True

            if derive_org and norm_kind == "ORG":
                for alias in derive_org_aliases(cleaned, allowlist=self._allowlist_lower):
                    if alias not in self._terms:
                        self._terms[alias] = ("ORG_ALIAS", "org_alias")
                        self._dirty = True

    def add_terms_from_rows(
        self,
        rows: Sequence[dict[str, object]],
        column_kinds: dict[str, str],
    ) -> None:
        """Seed dataset dictionary from sensitive table columns."""
        for row in rows:
            for col, kind in column_kinds.items():
                val = row.get(col)
                if val is None:
                    continue
                text = str(val).strip()
                if text:
                    self.add_term(text, kind=kind, detector="dataset_dict", derive_org=(kind.upper() == "ORG"))

    def _rebuild_locked(self) -> None:
        root = _ACNode()
        for term, (kind, detector) in self._terms.items():
            if term.lower() in self._allowlist_lower:
                continue
            node = root
            for ch in term:
                nxt = node.children.get(ch)
                if nxt is None:
                    nxt = _ACNode()
                    node.children[ch] = nxt
                node = nxt
            node.outputs.append((term, kind, detector))

        queue: deque[_ACNode] = deque()
        for child in root.children.values():
            child.fail = root
            queue.append(child)

        while queue:
            cur = queue.popleft()
            for ch, nxt in cur.children.items():
                fail = cur.fail
                while fail is not None and ch not in fail.children:
                    fail = fail.fail
                nxt.fail = fail.children[ch] if fail is not None and ch in fail.children else root
                if nxt.fail.outputs:
                    nxt.outputs.extend(nxt.fail.outputs)
                queue.append(nxt)

        self._root = root
        self._dirty = False

    def find_matches(
        self,
        text: str,
        *,
        allowlist: Iterable[str] = (),
    ) -> list[DatasetTermMatch]:
        if not text:
            return []
        extra_allow = {a.strip().lower() for a in allowlist if a and a.strip()}
        with self._lock:
            if self._dirty:
                self._rebuild_locked()
            if not self._terms:
                return []

            matches: list[DatasetTermMatch] = []
            node = self._root
            for idx, ch in enumerate(text):
                while node is not self._root and ch not in node.children:
                    node = node.fail or self._root
                node = node.children.get(ch, self._root)
                if node.outputs:
                    end = idx + 1
                    for term, kind, detector in node.outputs:
                        if term.lower() in extra_allow or term.lower() in self._allowlist_lower:
                            continue
                        start = end - len(term)
                        if start >= 0 and _whole_term_ok(text, start, end):
                            matches.append(
                                DatasetTermMatch(
                                    start=start,
                                    end=end,
                                    kind=kind,
                                    term=term,
                                    detector=detector,
                                )
                            )
            return matches


# ---------------------------------------------------------------------------
# Track 2: Global Free-Text Known 20-bit Bitset Index (>= 8 UTF-8 bytes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KnownEntry:
    value: str
    value_bytes: bytes
    placeholder: str
    kind: str
    score: float = RULE_FOUND_SCORE


@dataclass(frozen=True, slots=True)
class GlobalKnownMatch:
    start: int
    end: int
    kind: str
    value: str
    placeholder: str
    detector: str = "known"


def _gram20(data: bytes, i: int) -> int:
    """Compute Magpie's 20-bit 4-byte rolling hash index."""
    g = int.from_bytes(data[i : i + 4], "little")
    return ((g * 2654435761) & 0xFFFFFFFF) >> 12


def _stands_alone(kind: str, data: bytes, a: int, b: int) -> bool:
    before = data[a - 1] if a > 0 else 0
    after = data[b] if b < len(data) else 0
    if kind in {"PHONE", "BANK_CARD", "ID_CARD", "IDENTIFIER", "IBAN", "SSN", "PASSPORT", "SERIAL"}:
        return before not in _ALNUM_BYTES and after not in _ALNUM_BYTES
    if kind in {"IP", "MAC"}:
        if before in _IP_BEFORE_BYTES or after in _IP_AFTER_BYTES:
            return False
        return after != ord(".") or b + 1 >= len(data) or data[b + 1] not in _DIGITS_BYTES
    if kind == "EMAIL":
        if before in _EMAIL_BEFORE_BYTES or after in _EMAIL_AFTER_BYTES:
            return False
        return after not in (ord("."), ord("-")) or b + 1 >= len(data) or data[b + 1] not in _ALNUM_BYTES
    return not (before in _ALNUM_BYTES and data[a] in _ALNUM_BYTES) and not (
        after in _ALNUM_BYTES and data[b - 1] in _ALNUM_BYTES
    )


def _utf8_byte_to_char_map(text: str) -> list[int]:
    """Map UTF-8 byte offsets [0..len(b)] to Python str character offsets."""
    mapping: list[int] = [0] * (len(text.encode("utf-8")) + 1)
    byte_pos = 0
    for char_idx, ch in enumerate(text):
        n = len(ch.encode("utf-8"))
        for off in range(n):
            mapping[byte_pos + off] = char_idx
        byte_pos += n
    mapping[byte_pos] = len(text)
    return mapping


class GlobalKnownIndex:
    """Global 20-bit bitset index for previously masked values (>= 8 UTF-8 bytes)."""

    def __init__(self, min_known_bytes: int = MIN_KNOWN_BYTES) -> None:
        self._min_bytes = max(1, min_known_bytes)
        self._lock = threading.RLock()
        self._bits = bytearray(1 << 17)  # 2^20 bits = 128 KB
        self._buckets: dict[bytes, list[KnownEntry]] = {}
        self._scores: dict[str, float] = {}
        self._generation = 0

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def _set_bit(self, gram_idx: int) -> None:
        self._bits[gram_idx >> 3] |= 1 << (gram_idx & 7)

    def _has_bit(self, gram_idx: int) -> bool:
        return bool(self._bits[gram_idx >> 3] & (1 << (gram_idx & 7)))

    def add(
        self,
        placeholder: str,
        value: str,
        kind: str,
        *,
        score: float = RULE_FOUND_SCORE,
    ) -> bool:
        """Index a masked value if its UTF-8 byte length >= min_known_bytes (8)."""
        norm_kind = kind.strip().upper()
        if norm_kind == "TERM":
            return False
        val_bytes = value.encode("utf-8")
        if len(val_bytes) < self._min_bytes:
            return False

        head = val_bytes[: self._min_bytes]
        with self._lock:
            prev_score = self._scores.get(value)
            if prev_score is None or score > prev_score:
                self._scores[value] = score

            bucket = self._buckets.setdefault(head, [])
            for idx, entry in enumerate(bucket):
                if entry.value == value:
                    if placeholder < entry.placeholder or score > entry.score:
                        bucket[idx] = KnownEntry(
                            value=value,
                            value_bytes=val_bytes,
                            placeholder=min(placeholder, entry.placeholder),
                            kind=norm_kind if placeholder < entry.placeholder else entry.kind,
                            score=max(score, entry.score),
                        )
                        self._generation += 1
                    return False

            bucket.append(
                KnownEntry(
                    value=value,
                    value_bytes=val_bytes,
                    placeholder=placeholder,
                    kind=norm_kind,
                    score=score,
                )
            )
            self._set_bit(_gram20(val_bytes, 0))
            self._generation += 1
            return True

    def rebuild(self, entries: Iterable[tuple[str, str, str]]) -> None:
        """Rebuild bitset and buckets from active (placeholder, value, kind) tuples."""
        with self._lock:
            self._bits = bytearray(1 << 17)
            self._buckets.clear()
            self._scores.clear()
            for placeholder, value, kind in entries:
                self.add(placeholder, value, kind)
            self._generation += 1

    def find_matches(
        self,
        text: str,
        *,
        min_score: float = 0.8,
        allowlist: Iterable[str] = (),
        covered_kinds: set[str] | frozenset[str] | None = None,
    ) -> list[GlobalKnownMatch]:
        if not text:
            return []
        text_bytes = text.encode("utf-8")
        n = len(text_bytes)
        if n < self._min_bytes:
            return []

        allow_lower = {a.strip().lower() for a in allowlist if a and a.strip()}
        is_ascii = n == len(text)
        b2c = None if is_ascii else _utf8_byte_to_char_map(text)

        out: list[GlobalKnownMatch] = []
        with self._lock:
            if not self._buckets:
                return []
            i = 0
            limit = n - self._min_bytes
            while i <= limit:
                if not self._has_bit(_gram20(text_bytes, i)):
                    i += 1
                    continue
                head = text_bytes[i : i + self._min_bytes]
                candidates = self._buckets.get(head)
                if not candidates:
                    i += 1
                    continue
                best: KnownEntry | None = None
                for cand in candidates:
                    if covered_kinds is not None and cand.kind not in covered_kinds:
                        continue
                    if cand.value.lower() in allow_lower:
                        continue
                    sc = self._scores.get(cand.value, cand.score)
                    if sc < min_score:
                        continue
                    vb = cand.value_bytes
                    if best is not None and len(vb) <= len(best.value_bytes):
                        continue
                    end_b = i + len(vb)
                    if end_b > n or text_bytes[i:end_b] != vb:
                        continue
                    if not _stands_alone(cand.kind, text_bytes, i, end_b):
                        continue
                    best = cand

                if best is not None:
                    end_b = i + len(best.value_bytes)
                    char_start = i if is_ascii else b2c[i]  # type: ignore[index]
                    char_end = end_b if is_ascii else b2c[end_b]  # type: ignore[index]
                    out.append(
                        GlobalKnownMatch(
                            start=char_start,
                            end=char_end,
                            kind=best.kind,
                            value=best.value,
                            placeholder=best.placeholder,
                        )
                    )
                    i = end_b
                else:
                    i += 1
        return out
