"""In-process 37 MB AstrLink Guard ONNX NER wrapper (CPU int8 baseline, strict L2 Fail-Closed).

Ported from Magpie's `internal/pii/astrlink.go`, `internal/pii/guard/guard.go`,
and `internal/pii/guard/tokenizer.go`.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import logging
import math
import os
import struct
import sys
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np
import onnxruntime as ort

logger = logging.getLogger(__name__)

GUARD_MODEL_VERSION = "v0.1.3"
GUARD_REV = "7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4"

GUARD_FILES: tuple[tuple[str, int, str], ...] = (
    ("model_int8.onnx", 330781, "0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a"),
    ("model_int8.onnx_data", 37124608, "0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067"),
    ("tokenizer.json", 1502881, "0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4"),
)

# Exact 21 BIO tags from AstrLink Guard labels.json (guard.go:21-26)
BIO_LABELS: tuple[str, ...] = (
    "O",
    "B-email", "I-email",
    "B-phone", "I-phone",
    "B-account", "I-account",
    "B-payment_card", "I-payment_card",
    "B-ip_address", "I-ip_address",
    "B-url", "I-url",
    "B-common_secret", "I-common_secret",
    "B-private_address", "I-private_address",
    "B-private_date", "I-private_date",
    "B-private_person", "I-private_person",
)

# Strictly restricted to the 6 valid PII/Secret categories (url, ip_address, private_date excluded).
GUARD_LABEL_TO_KIND: dict[str, str] = {
    "private_person": "PERSON",
    "private_address": "ADDRESS",
    "phone": "PHONE",
    "email": "EMAIL",
    "account": "ACCOUNT",
    "payment_card": "ACCOUNT",
    "common_secret": "SECRET",
}

MAX_POS = 512
WINDOW = MAX_POS - 2  # 510
OVERLAP = 128
MIN_SCORE = 0.8
FLOOR_SCORE = 0.5
VOCAB_SIZE = 40003


class GuardUnavailableError(RuntimeError):
    """Raised under strict L2 Fail-Closed when AstrLink Guard is missing, corrupt, or fails."""


@dataclass(frozen=True, slots=True)
class GuardSpan:
    """Detected span in Python char offsets (with optional UTF-8/UTF-16 conversions)."""

    start: int
    end: int
    kind: str
    score: float
    raw_label: str = ""
    utf8_start: int | None = None
    utf8_end: int | None = None
    utf16_start: int | None = None
    utf16_end: int | None = None


def guard_cores() -> int:
    """Limit concurrent CPU inference cores: max(1, min(4, CPUs // 2))."""
    cpus = os.cpu_count() or 1
    return max(1, min(4, cpus // 2))


# ---------------------------------------------------------------------------
# UTF-8 / Python char / UTF-16 Offset Conversions
# ---------------------------------------------------------------------------


def char_to_utf8_byte_offsets(text: str) -> list[int]:
    """Return list of length len(text)+1 mapping Python char index -> UTF-8 byte offset."""
    out = [0] * (len(text) + 1)
    pos = 0
    for i, ch in enumerate(text):
        pos += len(ch.encode("utf-8"))
        out[i + 1] = pos
    return out


def utf8_byte_to_char_offsets(text: str) -> list[int]:
    """Return list of length len(text.encode('utf-8'))+1 mapping UTF-8 byte offset -> Python char index."""
    total_bytes = len(text.encode("utf-8"))
    out = [0] * (total_bytes + 1)
    pos = 0
    for i, ch in enumerate(text):
        n = len(ch.encode("utf-8"))
        for off in range(n):
            out[pos + off] = i
        pos += n
    out[pos] = len(text)
    return out


def char_to_utf16_offsets(text: str) -> list[int]:
    """Return list of length len(text)+1 mapping Python char index -> UTF-16 code unit offset."""
    out = [0] * (len(text) + 1)
    pos = 0
    for i, ch in enumerate(text):
        pos += 2 if ord(ch) > 0xFFFF else 1
        out[i + 1] = pos
    return out


def utf16_to_char_offsets(text: str) -> list[int]:
    """Return list of length utf16_len+1 mapping UTF-16 code unit offset -> Python char index."""
    u16_len = sum(2 if ord(ch) > 0xFFFF else 1 for ch in text)
    out = [0] * (u16_len + 1)
    pos = 0
    for i, ch in enumerate(text):
        units = 2 if ord(ch) > 0xFFFF else 1
        for off in range(units):
            out[pos + off] = i
        pos += units
    out[pos] = len(text)
    return out


def convert_span_offsets(
    text: str,
    start: int,
    end: int,
    *,
    from_unit: str = "char",
    to_unit: str = "utf16",
) -> tuple[int, int]:
    """Convert span offsets between 'char' (Python), 'utf8' (byte), and 'utf16' (JS/frontend)."""
    if from_unit == to_unit:
        return start, end
    if from_unit == "utf8":
        b2c = utf8_byte_to_char_offsets(text)
        c_start = b2c[max(0, min(start, len(b2c) - 1))]
        c_end = b2c[max(0, min(end, len(b2c) - 1))]
    elif from_unit == "utf16":
        u2c = utf16_to_char_offsets(text)
        c_start = u2c[max(0, min(start, len(u2c) - 1))]
        c_end = u2c[max(0, min(end, len(u2c) - 1))]
    else:
        c_start = max(0, min(start, len(text)))
        c_end = max(0, min(end, len(text)))

    if to_unit == "char":
        return c_start, c_end
    if to_unit == "utf8":
        c2b = char_to_utf8_byte_offsets(text)
        return c2b[c_start], c2b[c_end]
    if to_unit == "utf16":
        c2u = char_to_utf16_offsets(text)
        return c2u[c_start], c2u[c_end]
    raise ValueError(f"Unsupported offset unit: {to_unit!r}")


# ---------------------------------------------------------------------------
# Pure-Python XLM-RoBERTa Unigram + SentencePiece Charsmap Tokenizer
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _TokenPiece:
    token_id: int
    byte_start: int
    byte_end: int


class _UnigramTokenizer:
    """Faithful Python port of Magpie's tokenizer.go (HuggingFace Unigram + precompiled_charsmap)."""

    def __init__(
        self,
        pieces: dict[str, int],
        scores: list[float],
        max_len: int,
        unk_id: int,
        unk_cost: float,
        special: list[tuple[str, int, bool]],
        trie: list[int],
        norm_bytes: bytes,
        drop_space: bool,
    ) -> None:
        self.pieces = pieces
        self.scores = scores
        self.max_len = max_len
        self.unk_id = unk_id
        self.unk_cost = unk_cost
        self.special = special
        self.trie = trie
        self.norm_bytes = norm_bytes
        self.drop_space = drop_space

    @classmethod
    def from_file(cls, path: Path, expected_vocab_size: int = VOCAB_SIZE) -> _UnigramTokenizer:
        raw_json = json.loads(path.read_text(encoding="utf-8"))
        model = raw_json.get("model") or {}
        if model.get("type") != "Unigram" or len(model.get("vocab", [])) != expected_vocab_size:
            raise GuardUnavailableError(
                f"Unexpected tokenizer model type={model.get('type')!r}, vocab={len(model.get('vocab', []))}"
            )
        vocab = model["vocab"]
        pieces: dict[str, int] = {}
        scores: list[float] = [0.0] * len(vocab)
        max_len = 0
        least = 0.0
        for idx, entry in enumerate(vocab):
            piece = str(entry[0])
            sc = float(entry[1])
            scores[idx] = sc
            if piece not in pieces:
                pieces[piece] = idx
            max_len = max(max_len, len(piece.encode("utf-8")))
            least = min(least, sc)
        unk_id = int(model.get("unk_id", 3))
        unk_cost = least - 10.0

        special: list[tuple[str, int, bool]] = []
        for added in raw_json.get("added_tokens", []):
            if added.get("special"):
                special.append((str(added["content"]), int(added["id"]), bool(added.get("lstrip", False))))

        normalizer = raw_json.get("normalizer") or {}
        cm_b64 = normalizer.get("precompiled_charsmap", "")
        if not cm_b64 and normalizer.get("type") == "Sequence":
            norms = normalizer.get("normalizers") or []
            if norms:
                cm_b64 = norms[0].get("precompiled_charsmap", "")
        if not cm_b64:
            raise GuardUnavailableError("tokenizer.json missing precompiled_charsmap")
        raw_cm = base64.b64decode(cm_b64)
        if len(raw_cm) < 4:
            raise GuardUnavailableError("Invalid precompiled_charsmap")
        trie_bytes = struct.unpack_from("<I", raw_cm, 0)[0]
        if trie_bytes % 4 != 0 or 4 + trie_bytes > len(raw_cm):
            raise GuardUnavailableError("Corrupt precompiled_charsmap trie header")
        trie = list(struct.unpack_from(f"<{trie_bytes // 4}I", raw_cm, 4))
        norm_bytes = raw_cm[4 + trie_bytes :]

        pre = (raw_json.get("pre_tokenizer") or {}).get("pretokenizers") or []
        drop_space = bool(pre and pre[0].get("type") == "WhitespaceSplit")

        return cls(
            pieces=pieces,
            scores=scores,
            max_len=max_len,
            unk_id=unk_id,
            unk_cost=unk_cost,
            special=special,
            trie=trie,
            norm_bytes=norm_bytes,
            drop_space=drop_space,
        )

    def _transform(self, utf8_bytes: bytes) -> str | None:
        if not self.trie:
            return None
        pos = 0
        u = self.trie[pos]
        pos ^= ((u >> 10) << ((u & (1 << 9)) >> 6))
        for b in utf8_bytes:
            if b == 0:
                break
            pos ^= b
            if pos >= len(self.trie):
                return None
            u = self.trie[pos]
            if (u & ((1 << 31) | 0xFF)) != b:
                return None
            pos ^= ((u >> 10) << ((u & (1 << 9)) >> 6))
            if (u >> 8) & 1:
                if pos >= len(self.trie):
                    return None
                v = self.trie[pos]
                at = v & ((1 << 31) - 1)
                if at > len(self.norm_bytes):
                    return None
                end = self.norm_bytes.find(0, at)
                if end < 0:
                    end = len(self.norm_bytes)
                return self.norm_bytes[at:end].decode("utf-8", errors="replace")
        return None

    def _normalize(self, text: str, base_byte: int) -> list[tuple[str, int, int]]:
        out: list[tuple[str, int, int]] = []
        cur_byte = base_byte
        for ch in text:
            ch_bytes = ch.encode("utf-8")
            n = len(ch_bytes)
            transformed = self._transform(ch_bytes)
            if transformed is not None:
                for tch in transformed:
                    out.append((tch, cur_byte, cur_byte + n))
            else:
                out.append((ch, cur_byte, cur_byte + n))
            cur_byte += n
        return out

    def _pretokenize(self, nchars: list[tuple[str, int, int]]) -> list[list[tuple[str, int, int]]]:
        out: list[list[tuple[str, int, int]]] = []
        start = -1
        i = 0
        n = len(nchars)
        while i < n:
            if not nchars[i][0].isspace():
                if start < 0:
                    start = i
                i += 1
                continue
            if start >= 0:
                out.append(nchars[start:i])
                start = -1
            j = i
            while j < n and nchars[j][0].isspace():
                j += 1
            if not self.drop_space and i > 0 and "0" <= nchars[i - 1][0] <= "9":
                for k in range(i, j):
                    out.append([nchars[k]])
            i = j
        if start >= 0:
            out.append(nchars[start:n])
        return out

    def _unigram(self, out: list[_TokenPiece], word: list[tuple[str, int, int]]) -> None:
        encoded_chars = [c[0].encode("utf-8") for c in word]
        word_bytes = b"".join(encoded_chars)
        at: list[int] = [0]
        for cb in encoded_chars:
            at.append(at[-1] + len(cb))
        char_at = {b_off: idx for idx, b_off in enumerate(at)}

        total_len = len(word_bytes)
        best_score = [-1e30] * (total_len + 1)
        best_from = [-1] * (total_len + 1)
        best_id = [self.unk_id] * (total_len + 1)
        best_set = [False] * (total_len + 1)
        best_score[0] = 0.0
        best_set[0] = True

        for ci in range(len(word)):
            frm = at[ci]
            if not best_set[frm]:
                continue
            base = best_score[frm]
            single = False
            mb = at[ci + 1] - frm
            for cj in range(ci + 1, len(word) + 1):
                to = at[cj]
                if to - frm > self.max_len:
                    break
                piece_str = word_bytes[frm:to].decode("utf-8")
                tid = self.pieces.get(piece_str)
                if tid is None:
                    continue
                cand_score = base + self.scores[tid]
                if not best_set[to] or cand_score > best_score[to]:
                    best_score[to] = cand_score
                    best_from[to] = frm
                    best_id[to] = tid
                    best_set[to] = True
                if to - frm == mb:
                    single = True
            if not single:
                to = frm + mb
                cand_score = base + self.unk_cost
                if not best_set[to] or cand_score > best_score[to]:
                    best_score[to] = cand_score
                    best_from[to] = frm
                    best_id[to] = self.unk_id
                    best_set[to] = True

        rev: list[_TokenPiece] = []
        to = total_len
        while to > 0:
            frm = best_from[to]
            a_idx = char_at[frm]
            b_idx = char_at[to]
            rev.append(_TokenPiece(best_id[to], word[a_idx][1], word[b_idx - 1][2]))
            to = frm

        for idx in range(len(rev) - 1, -1, -1):
            tk = rev[idx]
            if tk.token_id == self.unk_id and out and out[-1].token_id == self.unk_id and idx < len(rev) - 1:
                last = out[-1]
                out[-1] = _TokenPiece(last.token_id, last.byte_start, tk.byte_end)
                continue
            out.append(tk)

    def _encode_plain(self, out: list[_TokenPiece], text: str, base_byte: int) -> None:
        if not text:
            return
        norm = self._normalize(text, base_byte)
        for piece in self._pretokenize(norm):
            mapped = [("▁" if ch == " " else ch, s, e) for ch, s, e in piece]
            if mapped[0][0] != "▁":
                mapped.insert(0, ("▁", mapped[0][1], mapped[0][2]))
            w = 0
            for i in range(1, len(mapped) + 1):
                if i == len(mapped) or mapped[i][0] == "▁":
                    self._unigram(out, mapped[w:i])
                    w = i

    def encode(self, text: str) -> list[_TokenPiece]:
        out: list[_TokenPiece] = []
        at = 0
        byte_offset = 0
        while at < len(text):
            best_pos = -1
            best_end = -1
            best_id = -1
            for sp_text, sp_id, lstrip in self.special:
                idx = text.find(sp_text, at)
                if idx < 0:
                    continue
                s, e = idx, idx + len(sp_text)
                if lstrip:
                    while s > at and text[s - 1].isspace():
                        s -= 1
                if best_pos < 0 or s < best_pos or (s == best_pos and e > best_end):
                    best_pos, best_end, best_id = s, e, sp_id
            if best_pos < 0:
                self._encode_plain(out, text[at:], byte_offset)
                break
            plain_seg = text[at:best_pos]
            self._encode_plain(out, plain_seg, byte_offset)
            seg_bytes = len(plain_seg.encode("utf-8"))
            sp_bytes = len(text[best_pos:best_end].encode("utf-8"))
            out.append(_TokenPiece(best_id, byte_offset + seg_bytes, byte_offset + seg_bytes + sp_bytes))
            byte_offset += seg_bytes + sp_bytes
            at = best_end
        return out


# ---------------------------------------------------------------------------
# Guard ONNX Runner (Lazy Load + Core Cap + Sliding Window + Idle Unload)
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _decode_bio(
    tokens: Sequence[_TokenPiece],
    lab: Sequence[int],
    prob: Sequence[float],
    b2c: Sequence[int],
    *,
    floor_score: float,
) -> list[GuardSpan]:
    spans: list[GuardSpan] = []
    cur_idx = -1
    for j, tk in enumerate(tokens):
        if tk.byte_start == tk.byte_end:
            continue
        tag = BIO_LABELS[lab[j]]
        if tag == "O":
            cur_idx = -1
            continue
        raw_label = tag[2:]
        if tag.startswith("B-") or cur_idx < 0 or spans[cur_idx].raw_label != raw_label:
            c_start = b2c[tk.byte_start]
            c_end = b2c[tk.byte_end]
            spans.append(
                GuardSpan(
                    start=c_start,
                    end=c_end,
                    kind=GUARD_LABEL_TO_KIND.get(raw_label, ""),
                    score=prob[j],
                    raw_label=raw_label,
                    utf8_start=tk.byte_start,
                    utf8_end=tk.byte_end,
                )
            )
            cur_idx = len(spans) - 1
        else:
            prev = spans[cur_idx]
            spans[cur_idx] = GuardSpan(
                start=prev.start,
                end=b2c[tk.byte_end],
                kind=prev.kind,
                score=min(prev.score, prob[j]),
                raw_label=prev.raw_label,
                utf8_start=prev.utf8_start,
                utf8_end=tk.byte_end,
            )

    filtered: list[GuardSpan] = []
    for sp in spans:
        if sp.score < floor_score:
            continue
        mapped_kind = GUARD_LABEL_TO_KIND.get(sp.raw_label)
        if not mapped_kind:
            continue
        filtered.append(sp)
    return filtered


class AstrLinkGuardRunner:
    """Lazy-loading CPU int8 ONNX runner for AstrLink Guard with strict L2 Fail-Closed guarantees."""

    def __init__(
        self,
        *,
        models_dir: Path | str | None = None,
        model_dir: Path | str | None = None,
        disk_cache_path: Path | str | None = None,
        min_score: float = MIN_SCORE,
        floor_score: float = FLOOR_SCORE,
        idle_unload_seconds: float = 300.0,
        lru_capacity: int = 20_000,
        inference_timeout_seconds: float = 30.0,
        verify_sha256: bool = True,
        prefer_coreml: bool = False,
        mock_finder: Callable[[str], Sequence[GuardSpan | dict[str, Any]]] | None = None,
    ) -> None:
        self._models_dir = Path(models_dir) if models_dir is not None else None
        self._explicit_model_dir = Path(model_dir) if model_dir is not None else None
        self._disk_cache_path = Path(disk_cache_path) if disk_cache_path is not None else None
        self._min_score = float(min_score)
        self._floor_score = float(floor_score)
        self._idle_unload_seconds = float(idle_unload_seconds)
        self._lru_capacity = max(1, int(lru_capacity))
        self._inference_timeout_seconds = float(inference_timeout_seconds)
        self._verify_sha256 = verify_sha256
        self._prefer_coreml = prefer_coreml
        self._mock_finder = mock_finder

        self._cores = guard_cores()
        self._concurrency_sem = threading.BoundedSemaphore(self._cores)
        self._load_lock = threading.Lock()
        self._state_lock = threading.RLock()

        self._session: ort.InferenceSession | None = None
        self._tokenizer: _UnigramTokenizer | None = None
        self._input_names: tuple[str, ...] = ()
        self._loaded_provider: str = "CPUExecutionProvider"
        self._idle_timer: threading.Timer | None = None
        self._generation = 0
        self._mock_loaded = False

        self._lru: OrderedDict[str, tuple[GuardSpan, ...]] = OrderedDict()
        self._disk_cache_loaded = False
        self._disk_cache: dict[str, list[dict[str, Any]]] = {}

    @property
    def cores(self) -> int:
        return self._cores

    @property
    def min_score(self) -> float:
        return self._min_score

    @property
    def loaded_provider(self) -> str:
        with self._state_lock:
            return self._loaded_provider

    def resolve_model_dir(self) -> Path | None:
        if self._explicit_model_dir is not None:
            return self._explicit_model_dir
        if self._models_dir is None:
            return None
        candidates = (
            self._models_dir / f"astrlink-guard-{GUARD_MODEL_VERSION}",
            self._models_dir / "astrlink-guard" / GUARD_REV[:12],
            self._models_dir / "astrlink-guard",
        )
        for cand in candidates:
            if cand.is_dir():
                return cand
        return candidates[0]

    def is_installed(self) -> bool:
        if self._mock_finder is not None:
            return True
        mdir = self.resolve_model_dir()
        if mdir is None or not mdir.is_dir():
            return False
        for fname, expected_size, _ in GUARD_FILES:
            fpath = mdir / fname
            if not fpath.is_file() or fpath.stat().st_size != expected_size:
                return False
        return True

    def is_loaded(self) -> bool:
        with self._state_lock:
            if self._mock_finder is not None:
                return self._mock_loaded
            return self._session is not None and self._tokenizer is not None

    def _schedule_idle_unload(self) -> None:
        if self._idle_unload_seconds <= 0:
            return
        with self._state_lock:
            if self._idle_timer is not None:
                self._idle_timer.cancel()
            timer = threading.Timer(self._idle_unload_seconds, self.unload)
            timer.daemon = True
            timer.start()
            self._idle_timer = timer

    def unload(self) -> None:
        """Release ONNX session and tokenizer memory after idle period or shutdown."""
        with self._state_lock:
            if self._idle_timer is not None:
                self._idle_timer.cancel()
                self._idle_timer = None
            self._session = None
            self._tokenizer = None
            self._input_names = ()
            self._mock_loaded = False
            self._generation += 1

    def _ensure_loaded(self) -> tuple[ort.InferenceSession, _UnigramTokenizer]:
        with self._state_lock:
            if self._session is not None and self._tokenizer is not None:
                return self._session, self._tokenizer

        with self._load_lock:
            with self._state_lock:
                if self._session is not None and self._tokenizer is not None:
                    return self._session, self._tokenizer

            mdir = self.resolve_model_dir()
            if mdir is None or not mdir.is_dir():
                raise GuardUnavailableError(
                    "AstrLink Guard ONNX model directory is not installed; L2 extraction blocked (Fail-Closed)"
                )

            for fname, expected_size, expected_sha in GUARD_FILES:
                fpath = mdir / fname
                if not fpath.is_file():
                    logger.warning("Missing AstrLink Guard file '%s' in '%s'", fname, mdir)
                    raise GuardUnavailableError(
                        f"Missing AstrLink Guard model component '{fname}'; L2 extraction blocked (Fail-Closed)"
                    )
                actual_size = fpath.stat().st_size
                if actual_size != expected_size:
                    raise GuardUnavailableError(
                        f"AstrLink Guard file '{fname}' size mismatch ({actual_size} != {expected_size}); Fail-Closed"
                    )
                if self._verify_sha256:
                    actual_sha = _sha256_file(fpath)
                    if actual_sha != expected_sha:
                        raise GuardUnavailableError(
                            f"AstrLink Guard file '{fname}' SHA-256 checksum failed; Fail-Closed"
                        )

            try:
                tok = _UnigramTokenizer.from_file(mdir / "tokenizer.json")
                sess_opts = ort.SessionOptions()
                sess_opts.intra_op_num_threads = self._cores
                sess_opts.inter_op_num_threads = 1
                providers = ["CPUExecutionProvider"]
                if self._prefer_coreml and sys.platform == "darwin":
                    avail = ort.get_available_providers()
                    if "CoreMLExecutionProvider" in avail:
                        providers = ["CoreMLExecutionProvider", "CPUExecutionProvider"]
                session = ort.InferenceSession(
                    str(mdir / "model_int8.onnx"),
                    sess_options=sess_opts,
                    providers=providers,
                )
            except GuardUnavailableError:
                raise
            except Exception as exc:
                logger.warning("Failed to load AstrLink Guard ONNX runtime: %s", exc)
                raise GuardUnavailableError(
                    "Failed to load AstrLink Guard ONNX runtime; L2 extraction blocked (Fail-Closed)"
                ) from exc

            with self._state_lock:
                self._session = session
                self._tokenizer = tok
                self._input_names = tuple(inp.name for inp in session.get_inputs())
                active_providers = session.get_providers()
                self._loaded_provider = active_providers[0] if active_providers else "CPUExecutionProvider"
                self._generation += 1
                return session, tok

    def _cache_key(self, text: str) -> str:
        return hashlib.sha256(f"{GUARD_REV}\x00{text}".encode("utf-8")).hexdigest()

    def _load_disk_cache_locked(self) -> None:
        if self._disk_cache_loaded:
            return
        self._disk_cache_loaded = True
        if self._disk_cache_path is None or not self._disk_cache_path.is_file():
            return
        try:
            raw = json.loads(self._disk_cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._disk_cache = {
                    str(k): list(v) for k, v in raw.items() if isinstance(v, list)
                }
        except Exception as exc:
            logger.debug("Ignoring unreadable Guard disk cache: %s", exc)
            self._disk_cache = {}

    def _save_disk_cache_locked(self) -> None:
        if self._disk_cache_path is None:
            return
        try:
            self._disk_cache_path.parent.mkdir(parents=True, exist_ok=True)
            # Only hashed keys + span offsets/labels/scores; NEVER plaintext.
            self._disk_cache_path.write_text(
                json.dumps(self._disk_cache, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.debug("Failed to persist Guard hashed cache: %s", exc)

    def _run_onnx_sliding_window(self, text: str) -> list[GuardSpan]:
        session, tok = self._ensure_loaded()
        tokens = tok.encode(text)
        n = len(tokens)
        if n == 0:
            return []

        starts: list[int] = []
        start = 0
        while True:
            starts.append(start)
            if start + WINDOW >= n:
                break
            start = start + WINDOW - OVERLAP

        lab = [0] * n
        prob = [0.0] * n
        margin = [-1] * n
        num_labels = len(BIO_LABELS)

        for w_start in starts:
            w_end = min(w_start + WINDOW, n)
            seq_ids = [0] + [tk.token_id for tk in tokens[w_start:w_end]] + [2]
            seq_len = len(seq_ids)
            input_ids = np.asarray([seq_ids], dtype=np.int64)
            attention_mask = np.ones((1, seq_len), dtype=np.int64)
            feed: dict[str, Any] = {}
            if "input_ids" in self._input_names:
                feed["input_ids"] = input_ids
            else:
                feed[self._input_names[0]] = input_ids
            if "attention_mask" in self._input_names:
                feed["attention_mask"] = attention_mask
            if "token_type_ids" in self._input_names:
                feed["token_type_ids"] = np.zeros((1, seq_len), dtype=np.int64)

            outputs = session.run(None, feed)
            logits = np.asarray(outputs[0], dtype=np.float32)
            # Expected shape: [1, seq_len, num_labels]
            if logits.ndim != 3 or logits.shape[2] != num_labels:
                raise GuardUnavailableError(f"Unexpected Guard logits shape {logits.shape}")
            win_logits = logits[0]
            for i in range(w_end - w_start):
                j = w_start + i
                mg = min(i, (w_end - w_start) - 1 - i)
                if mg <= margin[j]:
                    continue
                row = win_logits[i + 1]
                mx = float(np.max(row))
                best_c = int(np.argmax(row))
                exp_sum = float(sum(math.exp(float(v) - mx) for v in row))
                margin[j] = mg
                lab[j] = best_c
                prob[j] = 1.0 / exp_sum

        b2c = utf8_byte_to_char_offsets(text)
        return _decode_bio(tokens, lab, prob, b2c, floor_score=self._floor_score)

    def _run_mock_finder(self, text: str) -> list[GuardSpan]:
        assert self._mock_finder is not None
        raw_items = self._mock_finder(text)
        c2b = char_to_utf8_byte_offsets(text)
        c2u = char_to_utf16_offsets(text)
        out: list[GuardSpan] = []
        for item in raw_items:
            if isinstance(item, GuardSpan):
                raw_label = item.raw_label or item.kind.lower()
                mapped_kind = GUARD_LABEL_TO_KIND.get(raw_label) or (
                    item.kind if item.kind in set(GUARD_LABEL_TO_KIND.values()) else ""
                )
                if not mapped_kind or item.score < self._floor_score:
                    continue
                s_idx = max(0, min(item.start, len(text)))
                e_idx = max(0, min(item.end, len(text)))
                if s_idx >= e_idx:
                    continue
                out.append(
                    GuardSpan(
                        start=s_idx,
                        end=e_idx,
                        kind=mapped_kind,
                        score=float(item.score),
                        raw_label=raw_label,
                        utf8_start=c2b[s_idx],
                        utf8_end=c2b[e_idx],
                        utf16_start=c2u[s_idx],
                        utf16_end=c2u[e_idx],
                    )
                )
            elif isinstance(item, dict):
                raw_label = str(item.get("label") or item.get("raw_label") or item.get("kind") or "").lower()
                mapped_kind = GUARD_LABEL_TO_KIND.get(raw_label)
                if mapped_kind is None and str(item.get("kind", "")).upper() in set(GUARD_LABEL_TO_KIND.values()):
                    mapped_kind = str(item["kind"]).upper()
                score = float(item.get("score", 1.0))
                if not mapped_kind or score < self._floor_score:
                    continue
                s_idx = max(0, min(int(item["start"]), len(text)))
                e_idx = max(0, min(int(item["end"]), len(text)))
                if s_idx >= e_idx:
                    continue
                out.append(
                    GuardSpan(
                        start=s_idx,
                        end=e_idx,
                        kind=mapped_kind,
                        score=score,
                        raw_label=raw_label or mapped_kind.lower(),
                        utf8_start=c2b[s_idx],
                        utf8_end=c2b[e_idx],
                        utf16_start=c2u[s_idx],
                        utf16_end=c2u[e_idx],
                    )
                )
        with self._state_lock:
            self._mock_loaded = True
            self._generation = max(1, self._generation)
        return out

    def find_spans(
        self,
        text: str,
        *,
        min_score: float | None = None,
        timeout_seconds: float | None = None,
    ) -> list[GuardSpan]:
        """Run AstrLink Guard NER on text with strict Fail-Closed error/timeout handling."""
        if not text or len(text) < 2:
            return []

        threshold = self._min_score if min_score is None else max(self._floor_score, float(min_score))
        timeout = self._inference_timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        key = self._cache_key(text)

        with self._state_lock:
            cached = self._lru.get(key)
            if cached is not None:
                self._lru.move_to_end(key)
                self._schedule_idle_unload()
                return [sp for sp in cached if sp.score >= threshold]

            self._load_disk_cache_locked()
            disk_items = self._disk_cache.get(key)
            if disk_items is not None:
                c2b = char_to_utf8_byte_offsets(text)
                c2u = char_to_utf16_offsets(text)
                hydrated = tuple(
                    GuardSpan(
                        start=int(d["start"]),
                        end=int(d["end"]),
                        kind=str(d["kind"]),
                        score=float(d["score"]),
                        raw_label=str(d.get("raw_label", "")),
                        utf8_start=c2b[int(d["start"])],
                        utf8_end=c2b[int(d["end"])],
                        utf16_start=c2u[int(d["start"])],
                        utf16_end=c2u[int(d["end"])],
                    )
                    for d in disk_items
                    if str(d.get("kind")) in set(GUARD_LABEL_TO_KIND.values())
                )
                self._lru[key] = hydrated
                self._lru.move_to_end(key)
                while len(self._lru) > self._lru_capacity:
                    self._lru.popitem(last=False)
                self._schedule_idle_unload()
                return [sp for sp in hydrated if sp.score >= threshold]

        def _exec() -> list[GuardSpan]:
            acquired = self._concurrency_sem.acquire(timeout=max(0.1, timeout))
            if not acquired:
                raise GuardUnavailableError(
                    f"AstrLink Guard concurrency semaphore timed out after {timeout}s (Fail-Closed)"
                )
            try:
                if self._mock_finder is not None:
                    return self._run_mock_finder(text)
                return self._run_onnx_sliding_window(text)
            finally:
                self._concurrency_sem.release()

        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="astrlink-guard"
        )
        timed_out = False
        try:
            future = pool.submit(_exec)
            raw_spans = future.result(timeout=max(0.05, timeout))
        except GuardUnavailableError:
            raise
        except concurrent.futures.TimeoutError as exc:
            timed_out = True
            future.cancel()
            raise GuardUnavailableError(
                f"AstrLink Guard inference timed out after {timeout}s; L2 extraction blocked (Fail-Closed)"
            ) from exc
        except Exception as exc:
            raise GuardUnavailableError("AstrLink Guard inference failed; L2 extraction blocked (Fail-Closed)") from exc
        finally:
            # Never block on a hung inference thread after timeout; return Fail-Closed immediately.
            pool.shutdown(wait=not timed_out, cancel_futures=timed_out)

        c2b = char_to_utf8_byte_offsets(text)
        c2u = char_to_utf16_offsets(text)
        enriched = tuple(
            GuardSpan(
                start=sp.start,
                end=sp.end,
                kind=sp.kind,
                score=sp.score,
                raw_label=sp.raw_label,
                utf8_start=c2b[sp.start] if sp.utf8_start is None else sp.utf8_start,
                utf8_end=c2b[sp.end] if sp.utf8_end is None else sp.utf8_end,
                utf16_start=c2u[sp.start] if sp.utf16_start is None else sp.utf16_start,
                utf16_end=c2u[sp.end] if sp.utf16_end is None else sp.utf16_end,
            )
            for sp in raw_spans
        )

        with self._state_lock:
            self._lru[key] = enriched
            self._lru.move_to_end(key)
            while len(self._lru) > self._lru_capacity:
                self._lru.popitem(last=False)
            if self._disk_cache_path is not None:
                self._disk_cache[key] = [
                    {
                        "start": sp.start,
                        "end": sp.end,
                        "kind": sp.kind,
                        "score": sp.score,
                        "raw_label": sp.raw_label,
                    }
                    for sp in enriched
                ]
                self._save_disk_cache_locked()

        self._schedule_idle_unload()
        return [sp for sp in enriched if sp.score >= threshold]
