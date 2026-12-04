"""Anti-false-positive gates (modelTakes, modelFits, noNumbers, noIDs) ported from Magpie.

Rejects code identifiers, snake_case, UUIDs, hex hashes, vendor/tool IDs (req_*, toolu_*, call_*),
package names, assistant names, and uncued bare numbers, while allowing configured business IDs.
"""

from __future__ import annotations

import re
from typing import Iterable, Sequence

from .amount_rules import real_email_ok
from .zhname import ZH_ROLES, ZH_TITLES, ends_any, starts_any

_DIGITS = frozenset("0123456789")
_HEX_LOWER = frozenset("0123456789abcdef")

_RE_HEX = re.compile(r"^[0-9a-f]{7,64}$")
_RE_EVM = re.compile(r"^0[xX][0-9a-fA-F]{40}$")
_RE_DECIMAL = re.compile(r"^\d+\.\d+$")
_RE_HEX_LITERAL = re.compile(r"^0[xX][0-9a-fA-F]{1,16}$")
_RE_BVID = re.compile(r"^BV1[1-9A-HJ-NP-Za-km-z]{9}$|^(?i:av)[1-9]\d{0,11}$")
_RE_YOUTUBE_AT = re.compile(
    r"(?i)(?:^|[^a-z0-9.-])(?:(?:www|m|music)\.)?(?:(?:youtube|youtube-nocookie)\.com/"
    r"(?:(?:watch|playlist)\?(?:[^\s\"'<>&]*&)*(?:v|list)=|(?:shorts|embed|live|v|channel)/)|youtu\.be/)$"
)
_RE_YOUTUBE_ID = re.compile(r"^[A-Za-z0-9_-]{10,64}$")
_RE_CLOCK_IN = re.compile(r"(?:^|\s)\d{1,2}:\d{2}(?::\d{2})?Z?(?:\s|$)")
_RE_VERSION = re.compile(r"^v?\d+(?:\.\d+)+$")
_RE_SIZE = re.compile(r"^\d+ ?[x×] ?\d+$")
_RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_RE_UUID_IN = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_RE_MOD_CACHE = re.compile(r"^[0-9a-f]{16}@v\d+$")
_RE_LINK = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/)")
_RE_IDENT_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
_RE_WORDS_ONLY = re.compile(r"^_*[a-z]+(?:[-._][a-z]+)*_*/?$")
_RE_DASHED_MODEL = re.compile(r"^[a-z][a-z0-9.]*(?:-[a-z0-9.]+)+$")
_RE_SIZE_PART = re.compile(r"^(?:\d+x)?\d+(?:\.\d+)?[bkm]$|^20\d{6}$")
_RE_DATE_IN = re.compile(r"(?:^|-)20\d\d-[01]\d-[0-3]\d(?:-|$)")
_RE_SLUG = re.compile(r"^[a-z0-9][a-z0-9._@-]*(?:/[a-z0-9._@-]+)+$")
_RE_FILENAME = re.compile(r"^[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.[a-z][a-z0-9]{0,4}$")
_RE_DIGEST = re.compile(r"^(?i:md5|sha-?(?:1|224|256|384|512)|blake2b?|blake3)[ :=-]+[0-9a-fA-F]{32,128}$")
_RE_SRI = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}[}\"',;)\]]*$")
_RE_MODULE = re.compile(r"^(?:[a-z]+:)?@?[A-Za-z0-9_.~-]+(?:(?:/|::)[A-Za-z0-9_.~@-]+)*$")
_RE_DEP_RANGE = re.compile(r"^(?:[~^]|[<>]=?|=)?[vV]?\d+(?:\.(?:\d+|[xX*]))*(?:[-+][0-9A-Za-z.-]+)?$")
_RE_PIN_VERSION = re.compile(r"^[\^~]?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]*[0-9A-Za-z])?")
_RE_INSTALL = re.compile(
    r"(?:^|[\s;&|(`$])(?:npm|pnpm|yarn|bun|npx|pip|pip3|uv|poetry|pipx|cargo|gem|composer|deno|go)"
    r"(?: +(?:pip|-[\w-]+))* +(?:add|install|i|remove|rm|uninstall|un|get|require|update|upgrade|up)(?: |$)"
)
_RE_HOST_TAIL = re.compile(r"^(?:\.[a-z0-9-]+)*\.[a-z]{2,6}(?:[/:\s\"'),`]|$)")

_KEY_HEADS = frozenset({"sk", "rk", "pk", "whsec", "shpat", "shpss", "xoxb", "xoxp"})
_NAME_PARTICLES = frozenset({
    "van", "von", "der", "den", "de", "da", "del", "della",
    "di", "du", "la", "le", "bin", "binti", "al", "el",
    "y", "dos", "das", "do", "ter", "ten", "zu",
})
_ASSISTANT_NAMES = frozenset({
    "claude", "chatgpt", "gpt", "codex", "gemini", "copilot",
    "grok", "kimi", "qwen", "deepseek", "cursor", "devin",
    "kiro", "opencode", "opus", "sonnet", "haiku", "fable",
    "glm", "doubao", "magpie", "jev",
})

_ACCOUNT_CUES = (
    "account", "acct", "a/c", "iban", "routing", "sort code", "card",
    "账号", "帐号", "账户", "帐户", "卡号", "户名", "银行卡", "对公",
)
_SECRET_CUES = ("key", "token", "secret", "password", "passwd", "密钥", "密码", "令牌")
_PHONE_CUES = ("phone", "tel", "mobile", "cell", "call", "whatsapp", "sms", "电话", "手机", "联系", "致电")
_NUMBER_SECRET_NAMES = (
    "key", "token", "secret", "password", "passwd", "pass", "pwd", "passcode", "pin",
    "密钥", "密码", "令牌", "口令",
)

# Thing vs person disambiguation sets (ported from thingname.go)
_NAME_BEFORE = frozenset({
    "colleague", "coworker", "co-worker", "teammate", "friend", "boss", "manager", "wife", "husband",
    "mom", "mum", "dad", "mother", "father", "son", "daughter", "brother", "sister", "aunt", "uncle",
    "cousin", "grandma", "grandpa", "boyfriend", "girlfriend", "fiance", "fiancee", "teacher", "student",
    "client", "customer", "mr", "mrs", "ms", "miss", "dr", "prof", "dear", "hi", "hello", "hey",
    "thanks", "thank", "cc", "ask", "tell", "told", "asked", "email", "emailed", "call", "called",
    "text", "texted", "meet", "met", "named", "by",
})
_NAME_AFTER = frozenset({
    "said", "says", "told", "tells", "asked", "asks", "wrote", "writes", "replied", "thinks",
    "thought", "wants", "wanted", "likes", "liked", "loves", "prefers", "recommends", "recommended",
    "suggested", "mentioned", "emailed", "texted", "called", "messaged", "lives", "works", "worked",
    "jr", "sr",
})
_THING_BEFORE = frozenset({
    "use", "uses", "using", "used", "install", "installed", "installing", "uninstall", "download",
    "downloaded", "downloading", "open", "opened", "launch", "launched", "buy", "bought", "try",
    "tried", "trying", "app", "apps", "tool", "tools", "vs", "versus",
})
_THING_AFTER = frozenset({
    "app", "apps", "application", "beta", "pro", "plus", "premium", "vs", "versus", "supports",
    "syncs", "costs", "lets", "offers", "runs", "crashes", "crashed", "integrates", "exports", "imports",
})
_PERSON_WORDS = frozenset({
    "he", "she", "him", "her", "his", "hers", "himself", "herself",
    "colleague", "colleagues", "coworker", "teammate", "friend", "boss", "manager", "wife", "husband",
    "mom", "mum", "dad", "mother", "father", "son", "daughter", "brother", "sister", "boyfriend",
    "girlfriend", "teacher", "client", "customer", "mr", "mrs", "ms", "dr", "dear", "hi", "hello",
    "hey", "thanks", "regards", "cc", "said", "says", "told", "tells", "asked", "emailed", "texted",
    "birthday", "married",
})
_ZH_PERSON_WORDS = ("他", "她", "同事", "朋友", "老板", "先生", "女士", "老师", "说", "告诉")
_ZH_THING_AFTER = ("这个软件", "这个应用", "这个工具", "这款", "应用", "软件", "客户端", "插件")

# ID protection sets (ported from ids.go)
_PERSONAL_KINDS = frozenset({
    "PERSON", "ADDRESS", "PHONE", "EMAIL", "ACCOUNT", "BANK_CARD", "ID_CARD",
    "SSN", "PASSPORT", "IBAN", "BIRTHDAY", "MAC", "SERIAL", "USERNAME", "HOSTNAME", "IP", "BUCKET",
})
_RE_ELEMENT_TOKEN = re.compile(r"^s[0-9a-f]{8}:[0-9]+$")


def _word_byte(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")


def _is_ascii(v: str) -> bool:
    return v.isascii()


def _count_digits(v: str) -> int:
    return sum(1 for ch in v if "0" <= ch <= "9")


def snake_word(v: str) -> bool:
    """Return True if v is ASCII letters/digits joined by underscores (sequential_cutoff, mcp__codex_app)."""
    if "_" not in v or v.strip("_") == "":
        return False
    return all(_word_byte(ch) for ch in v)


def made_id(v: str) -> bool:
    """Return True if v has vendor/tool ID shape (req_011CS..., toolu_01A..., call_x9...)."""
    if "_" not in v:
        return False
    prefix, rest = v.split("_", 1)
    if not (2 <= len(prefix) <= 8) or len(rest) < 8:
        return False
    if not all("a" <= ch <= "z" for ch in prefix):
        return False
    plain = True
    for ch in rest:
        if ch in ("_", "-"):
            plain = False
        elif not (("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")):
            return False
    return plain or (prefix not in _KEY_HEADS)


def _model_name(v: str) -> bool:
    if not _RE_DASHED_MODEL.match(v):
        return False
    if _RE_DATE_IN.search(v):
        return True
    return any(_RE_SIZE_PART.match(part) for part in v.split("-"))


def names_thing(v: str) -> bool:
    if ":" in v:
        u, n = v.split(":", 1)
        if n and n.isdigit():
            v = u
    if (
        _RE_UUID.match(v)
        or _RE_DIGEST.match(v)
        or _RE_SRI.match(v)
        or _RE_SLUG.match(v)
        or _RE_FILENAME.match(v)
        or _model_name(v)
    ):
        return True
    if not any(c in v for c in " \t\n"):
        if v.startswith(("/", "~/", "./", "../")) or (len(v) > 3 and v[1] == ":" and v[2] == "\\"):
            return True
    return False


def _version_value(v: str) -> bool:
    return bool(_RE_VERSION.match(v))


def public_id(s: str, a: int, b: int) -> bool:
    v = s[a:b]
    if _RE_BVID.match(v):
        return True
    if not _RE_YOUTUBE_ID.match(v):
        return False
    return bool(_RE_YOUTUBE_AT.search(s[max(0, a - 160) : a]))


def program_words(v: str) -> bool:
    if "_" in v:
        return True
    return _is_ascii(v) and any(ch.isalpha() for ch in v) and not any(ch.isupper() or ch.isdigit() for ch in v)


def words_only(v: str) -> bool:
    return bool(_RE_WORDS_ONLY.match(v))


def assigned_secret(s: str, a: int) -> bool:
    before = s[max(0, a - 64) : a].rstrip(" \t\"'`“「").lower()
    for sep in ("=", ":", "：", " is", " was", "是", "为", "為"):
        if not before.endswith(sep):
            continue
        name = before[: len(before) - len(sep)].rstrip(" \t\"'`:")
        i = len(name)
        while i > 0 and (_word_byte(name[i - 1]) or name[i - 1] in (".", "-")):
            i -= 1
        if i == len(name):
            return any(ord(c[0]) >= 0x80 and name.endswith(c) for c in _SECRET_CUES)
        tail = name[i:]
        return (
            any(ord(c[0]) < 0x80 and c in tail for c in _SECRET_CUES)
            or "pass" in tail
            or "pwd" in tail
            or "credential" in tail
        )
    return False


def _pinned_after(s: str, b: int) -> bool:
    rest = s[b:]
    for op in ("===", "==", ">=", "<=", "~=", "!="):
        if rest.startswith(op):
            tail = rest[len(op) :].lstrip(" ")
            return bool(tail) and "0" <= tail[0] <= "9"
    return False


def _code_head(h: str) -> str:
    h = h.lstrip(" \t")
    i = 0
    while i < len(h) and "0" <= h[i] <= "9":
        i += 1
    if i > 0:
        for sep in ("→", "\t", ":", "|"):
            if h[i:].startswith(sep):
                h = h[i + len(sep) :].lstrip(" \t")
                break
    if h and h[0] in ("+", "-"):
        h = h[1:].lstrip(" \t")
    return h


def _word_end(s: str, w: str) -> bool:
    return s.endswith(w) and (len(s) == len(w) or not _word_byte(s[len(s) - len(w) - 1]))


def _module_at(s: str, a: int, b: int) -> bool:
    if not _RE_MODULE.match(s[a:b]):
        return False
    line = s.rfind("\n", 0, a) + 1
    head = _code_head(s[line:a])
    nl = s.find("\n", b)
    end = len(s) if nl < 0 else nl
    tail = s[b:end].lstrip(" \t")
    q = head.rstrip(" \t")
    if q and q[-1] in ("'", '"', "`"):
        if not tail or tail[0] != q[-1]:
            return False
        q = q[:-1].rstrip(" \t")
        if q.endswith("("):
            q = q[:-1].rstrip(" \t")
            return _word_end(q, "require") or _word_end(q, "import")
        if not _word_end(q, "from"):
            return q == "import"
        q = q[:-4].rstrip(" \t")
        return q.startswith(("import", "export")) or q.endswith(("}", "*")) or q == ""
    trimmed_head = head.rstrip(" \t")
    if trimmed_head == "from":
        return tail.startswith("import ")
    if trimmed_head == "import":
        return tail == "" or tail[0] in (",", ";") or tail.startswith("as ")
    if trimmed_head in ("use", "extern crate"):
        return tail.startswith("::") or tail == "" or tail[0] in (";", "{")
    return False


def _dep_version(v: str) -> bool:
    if v.startswith(("workspace:", "catalog:", "npm:", "file:", "link:", "portal:", "git+", "git:", "github:", "http://", "https://")):
        return True
    if v in ("*", "latest", "next", "beta", "canary", "x"):
        return True
    parts = v.replace("||", " ").replace(" - ", " ").split()
    return bool(v) and all(_RE_DEP_RANGE.match(p) for p in parts)


def _dependency_at(s: str, a: int, b: int) -> bool:
    if a > 0 and s[a - 1] == '"' and b < len(s) and s[b] == '"':
        rest = s[b + 1 :].lstrip(" \t")
        if not rest.startswith(":"):
            return False
        rest = rest[1:].lstrip(" \t")
    else:
        line = s.rfind("\n", 0, a) + 1
        if s[line:a].strip(" \t") != "":
            return False
        rest = s[b:].lstrip(" \t")
        if not rest.startswith("=") or rest.startswith("=="):
            return False
        rest = rest[1:].lstrip(" \t")
        if rest.startswith("{"):
            return rest[1:].lstrip(" \t").startswith("version")
    if not rest.startswith('"'):
        return False
    end_q = rest.find('"', 1)
    if end_q < 0:
        return False
    return _dep_version(rest[1:end_q])


def _under_packages(s: str, a: int) -> bool:
    return s[:a].endswith(("node_modules/", "node_modules\\", "site-packages/", "site-packages\\"))


def _missing_module_at(s: str, a: int, b: int) -> bool:
    if a == 0 or b >= len(s) or s[a - 1] not in ("'", '"', "`") or s[b] != s[a - 1]:
        return False
    t = s[: a - 1].rstrip(" \t")
    q = t[max(0, len(t) - 64) :].lower()
    return any(_word_end(q, w) for w in ("find module", "find package", "module named", "resolve", "resolve import", "resolve module"))


def _installed_at(s: str, a: int, b: int) -> bool:
    if b < len(s) and not s[b].isspace() and s[b] not in ";|&)":
        return False
    line = s.rfind("\n", 0, a) + 1
    matches = list(_RE_INSTALL.finditer(s[line:a]))
    if not matches:
        return False
    args = s[line + matches[-1].end() : a].split()
    if a > 0 and not s[a - 1].isspace():
        return False
    if any(any(ch in w for ch in ";&|<>$`") for w in args):
        return False
    if args and args[-1].startswith("-"):
        flag = args[-1].lower()
        if any(kw in flag for kw in ("token", "key", "pass", "secret", "auth", "cred")):
            return False
    return True


def _pinned_at(s: str, a: int, b: int) -> bool:
    if b >= len(s) or s[b] != "@" or s[a:b].lower() != s[a:b]:
        return False
    m = _RE_PIN_VERSION.match(s[b + 1 :])
    if not m:
        return False
    end_idx = b + 1 + m.end()
    return not (end_idx < len(s) and s[end_idx] == ".")


def package_at(s: str, a: int, b: int) -> bool:
    def _mod_byte(c: str) -> bool:
        return _word_byte(c) or c in ".-~@"

    while b + 1 < len(s) and s[b] == "/" and _mod_byte(s[b + 1]):
        b += 1
        while b < len(s) and _mod_byte(s[b]):
            b += 1
    if a > 2 and s[a - 1] == "/":
        i = a - 1
        while i > 0 and _mod_byte(s[i - 1]):
            i -= 1
        if i < a - 2 and s[i] == "@":
            a = i
    if not _RE_MODULE.match(s[a:b]):
        return False
    return (
        _module_at(s, a, b)
        or _dependency_at(s, a, b)
        or _under_packages(s, a)
        or _missing_module_at(s, a, b)
        or _installed_at(s, a, b)
        or _pinned_at(s, a, b)
    )


def _camel_product(v: str) -> bool:
    lower = 0
    for ch in v:
        if "a" <= ch <= "z":
            lower += 1
        elif "A" <= ch <= "Z":
            if lower >= 3:
                return True
            lower = 0
        else:
            lower = 0
    return False


def _host_in(s: str, w: str) -> bool:
    ls, lw = s.lower(), w.lower()
    needle = lw + "."
    i = 0
    while True:
        k = ls.find(needle, i)
        if k < 0:
            return False
        i = k + 1
        if k > 0 and ls[k - 1] not in "/.@ \t\n\"'(`":
            continue
        if _RE_HOST_TAIL.match(ls[k + len(lw) :]):
            return True


def _thing_named(s: str, a: int, b: int) -> bool:
    tail_stripped = s[b:].lstrip("*_`\"'”)")
    if tail_stripped.startswith(("'s", "’s")):
        return False
    cs = 0
    for idx in range(a - 1, -1, -1):
        c = s[idx]
        if c in "\n?!;。！？；" or (c == "." and idx + 1 < len(s) and s[idx + 1] == " "):
            cs = idx + 1
            break
    ce = len(s)
    for idx in range(b, len(s)):
        c = s[idx]
        if c in "\n?!;。！？；" or (c == "." and (idx + 1 == len(s) or s[idx + 1] == " ")):
            ce = idx
            break

    before = s[cs:a].rstrip(" \t*_`\"'“(")
    words_before = re.findall(r"[a-z0-9'-]+", before.lower())
    words_before = [w for w in words_before if w not in ("the", "a", "an")]
    prev = words_before[-1] if words_before and before and before[-1].isalnum() and ord(before[-1]) < 128 else ""

    after = s[b:ce].lstrip(" \t*_`\"'”)")
    next_word = ""
    if after and not after.startswith(("'s ", "’s ")) and ord(after[0]) < 128 and after[0].isalpha():
        ws = re.findall(r"[a-z0-9'-]+", after.lower())
        next_word = ws[0] if ws else ""

    if prev in _NAME_BEFORE or next_word in _NAME_AFTER or ends_any(s[cs:a].rstrip(" "), ZH_ROLES, True) or starts_any(s[b:ce].lstrip(" "), ZH_TITLES):
        return False
    if prev in _THING_BEFORE or next_word in _THING_AFTER or starts_any(s[b:ce].lstrip(" "), _ZH_THING_AFTER):
        return True
    clause = (s[cs:a] + " " + s[b:ce]).lower()
    clause_words = {w.removesuffix("'s") for w in re.findall(r"[a-z0-9'-]+", clause)}
    if (clause_words & _PERSON_WORDS) or any(zh in clause for zh in _ZH_PERSON_WORDS):
        return False
    return False


def _person_fits(s: str, a: int, b: int, v: str, args: bool = False) -> bool:
    if any(ch in v for ch in "0123456789/\\@<>|=_"):
        return False
    if _is_ascii(v) and not any(ch.isupper() for ch in v):
        return False
    for i in range(len(v) - 1):
        if v[i] == "." and v[i + 1].isascii() and v[i + 1].isalpha():
            return False
    if a > 0 and (s[a - 1] in ("/", "\\") or (s[a - 1] == "." and a > 1 and s[a - 2] in ("/", "\\"))):
        return False
    if b < len(s) and s[b] in ("/", "\\"):
        return False
    if ":" in v:
        return False
    words = v.split()
    if len(words) == 1 and (all("A" <= ch <= "Z" for ch in v) or _camel_product(v) or _host_in(s, v)):
        return False
    if len(words) == 1 and _is_ascii(v) and not args and _thing_named(s, a, b):
        return False
    for i, w in enumerate(words):
        if "a" <= w[0] <= "z" and (i == 0 or w not in _NAME_PARTICLES):
            return False
        if w.lower() in _ASSISTANT_NAMES:
            return False
    return True


def _number_like(v: str) -> bool:
    if _RE_SIZE.match(v) or ".." in v:
        return False
    letters = 0
    for ch in v:
        if "0" <= ch <= "9" or ch in " -.()+/":
            continue
        if ch.isalpha():
            letters += 1
        else:
            return False
    return letters <= 4 and _count_digits(v) * 2 > len(v)


def _epoch_number(v: str) -> bool:
    return len(v) in (10, 13) and v.startswith("1") and v.isdigit()


def _cued(s: str, at: int, cues: tuple[str, ...]) -> bool:
    before = s[max(0, at - 40) : at].lower()
    return any(c in before for c in cues)


def _secret_cued(s: str, at: int) -> bool:
    before = s[max(0, at - 40) : at].lower()
    for c in _SECRET_CUES:
        k = before.rfind(c)
        if k < 0:
            continue
        gap = before[k + len(c) :].lstrip("_")
        # Trim alphanumeric tail of cue name
        idx = 0
        while idx < len(gap) and (gap[idx] == "_" or gap[idx].isalnum()):
            idx += 1
        gap = gap[idx:]
        words = [w for w in re.split(r"[^\w]+", gap) if w]
        if not words or (len(words) == 1 and words[0] in ("is", "was", "是", "为")):
            return True
    return False


def _number_named_secret(s: str, a: int) -> bool:
    before = s[max(0, a - 40) : a].lower()
    while True:
        t = before.rstrip(" \t\"'`=:：>“「")
        for sep in (" is", " was", "是", "为", "為"):
            if t.endswith(sep):
                t = t[: -len(sep)]
        if t == before:
            break
        before = t
    if not before:
        return False
    for c in _NUMBER_SECRET_NAMES:
        if before.endswith(c) and (
            c != "pin" or len(before) == 3 or not before[-4].isalpha()
        ):
            return True
    return False


def _id_after(s: str, a: int) -> bool:
    t = s[max(0, a - 24) : a].rstrip(" :=#(>\"'`")
    if len(t) < 2 or t[-2:].lower() != "id":
        return False
    return len(t) == 2 or not t[-3].isalpha() or (t[-2] == "I" and t[-1] == "d")


def _pattern_words(v: str) -> bool:
    parts = v.split("|")
    if len(parts) < 3:
        return False
    return all(p and any(ch.isalpha() for ch in p) and all(_word_byte(ch) or ch in ".-" for ch in p) for p in parts)


def _in_userinfo(s: str, a: int) -> bool:
    i = a
    while i > 0 and s[i - 1] not in " \t\r\n/?#\"'<>@`":
        i -= 1
    if i < 3 or s[i - 3 : i] != "://":
        return False
    j = i - 3
    k = j
    while k > 0 and (s[k - 1].isalnum() or s[k - 1] in "+.-"):
        k -= 1
    while k < j and not s[k].isalpha():
        k += 1
    return k < j


def model_takes(
    kind: str,
    value: str,
    *,
    business_patterns: Sequence[re.Pattern[str]] = (),
) -> bool:
    """Gate a model-detected value by its internal shape (ported from model.go modelTakes)."""
    if not value:
        return False
    norm_kind = kind.strip().upper()
    if any(pat.fullmatch(value) for pat in business_patterns):
        return True
    if _RE_HEX_LITERAL.match(value):
        return False
    if norm_kind == "SECRET":
        return (
            len(value) >= 8
            and not made_id(value)
            and not names_thing(value)
            and not _version_value(value)
        )
    if norm_kind == "PERSON":
        return len(value) >= 2 and any(ch.isalpha() for ch in value) and not snake_word(value)
    if norm_kind == "ACCOUNT":
        return not made_id(value)
    if norm_kind == "EMAIL":
        return "@" in value and real_email_ok(value)
    return True


def model_fits(
    s: str,
    a: int,
    b: int,
    kind: str,
    *,
    args: bool = False,
    business_patterns: Sequence[re.Pattern[str]] = (),
) -> bool:
    """Gate a model-detected span s[a:b] by surrounding context (ported from model.go modelFits)."""
    if a < 0 or b > len(s) or a >= b:
        return False
    if (a > 0 and _word_byte(s[a - 1]) and _word_byte(s[a])) or (
        b < len(s) and _word_byte(s[b - 1]) and _word_byte(s[b])
    ):
        return False

    v = s[a:b]
    norm_kind = kind.strip().upper()

    if any(pat.fullmatch(v) for pat in business_patterns):
        return True

    if public_id(s, a, b):
        return False
    if _RE_EVM.match(v):
        return norm_kind == "SECRET" and _secret_cued(s, a)
    if package_at(s, a, b):
        return False

    if norm_kind == "PERSON":
        return _person_fits(s, a, b, v, args=args)

    if norm_kind == "ACCOUNT":
        if (_RE_HEX.match(v) and any(ch in "abcdef" for ch in v)) or _RE_VERSION.match(v) or not _number_like(v):
            return False
        return (not v.isdigit()) or _cued(s, a, _ACCOUNT_CUES)

    if norm_kind == "PHONE":
        if not _number_like(v) or _count_digits(v) < 7 or _epoch_number(v) or _RE_DECIMAL.match(v) or v[0].isalpha():
            return False
        return (not v.isdigit()) or v[0] == "0" or _cued(s, a, _PHONE_CUES)

    if norm_kind == "ADDRESS":
        if _is_ascii(v) and not any(c in v for c in " \t\n") and ("/" in v or "\\" in v):
            return False
        if program_words(v):
            return False
        return any(ch.isalpha() for ch in v)

    if norm_kind == "SECRET":
        if b < len(s) and s[b] == "(" and _RE_IDENT_PATH.match(v):
            return False
        if (
            not _word_byte(v[0])
            or _pattern_words(v)
            or ("\\|" in v or "\\b" in v)
            or _id_after(s, a)
            or (" " in v and bool(_RE_CLOCK_IN.search(v)))
            or bool(_RE_UUID_IN.search(v))
            or '": ' in v
            or '", "' in v
            or bool(_RE_LINK.match(v))
        ):
            return False
        if (a > 1 and s[a - 1] in ("+", "/") and _word_byte(s[a - 2])) or (
            b + 1 < len(s) and s[b] in ("+", "/") and _word_byte(s[b + 1])
        ):
            return False
        fields = v.split()
        if (len(fields) > 1 and bool(_RE_HEX.match(fields[0]))) or _RE_MOD_CACHE.match(v):
            return False
        if _pinned_after(s, b):
            return False
        if v.isdigit():
            return _number_named_secret(s, a)
        if words_only(v) and not assigned_secret(s, a):
            return False
        return not _RE_HEX.match(v) or _secret_cued(s, a)

    if norm_kind == "EMAIL":
        return _word_byte(v[0]) and not _RE_MOD_CACHE.match(v) and not _in_userinfo(s, a)

    return True


def _in_decimal(s: str, a: int, b: int) -> bool:
    return (a >= 2 and s[a].isdigit() and s[a - 1] == "." and s[a - 2].isdigit()) or (
        b + 1 < len(s) and s[b - 1].isdigit() and s[b] == "." and s[b + 1].isdigit()
    )


def _json_number(s: str, a: int, b: int) -> bool:
    if a >= b or not s[a:b].isdigit():
        return False
    k = b
    while k < len(s) and s[k] in " \t\n\r":
        k += 1
    if k < len(s) and s[k] not in ",}]":
        return False
    i = a - 1
    while i >= 0 and s[i] in " \t\n\r":
        i -= 1
    if i < 0:
        return False
    if s[i] == ":":
        i -= 1
        while i >= 0 and s[i] in " \t\n\r":
            i -= 1
        return i >= 0 and s[i] == '"'
    if s[i] in ("[", ","):
        while i >= 0:
            if s[i] == "[":
                return True
            if s[i] not in "0123456789,.-+eE \t\n\r":
                return False
            i -= 1
    return False


def should_drop_number_or_id(
    s: str,
    a: int,
    b: int,
    kind: str,
    detector: str,
    *,
    business_patterns: Sequence[re.Pattern[str]] = (),
) -> bool:
    """Filter out decimal fragments, bare JSON numbers, UUIDs, and hex hashes (noNumbers/noIDs)."""
    if detector in ("dataset_dict", "org_alias", "custom_term", "custom_rule", "word"):
        return False
    v = s[a:b]
    if any(pat.fullmatch(v) for pat in business_patterns):
        return False
    norm_kind = kind.strip().upper()
    if norm_kind in _PERSONAL_KINDS and (_in_decimal(s, a, b) or _json_number(s, a, b)):
        return True

    # noIDs: protect UUIDs and >=32-hex hashes from partial or model/rule false masking.
    def _hex_or_hyphen(ch: str) -> bool:
        return ch in _HEX_LOWER or ch == "-" or ("A" <= ch <= "F")

    if _RE_ELEMENT_TOKEN.match(v):
        return detector not in ("known",)
    l, r = a, b
    while l > 0 and _hex_or_hyphen(s[l - 1]):
        l -= 1
    while r < len(s) and _hex_or_hyphen(s[r]):
        r += 1
    while l < r and s[l] == "-":
        l += 1
    while r > l and s[r - 1] == "-":
        r -= 1
    if l < r:
        whole = s[l:r]
        is_uuid = bool(_RE_UUID.match(whole))
        is_long_hex = len(whole) >= 32 and all(ch in _HEX_LOWER or ("A" <= ch <= "F") for ch in whole)
        if is_uuid or is_long_hex:
            if a > l or b < r:
                return True
            if detector in ("astrlink_guard", "model") and norm_kind != "SECRET":
                return True
            if detector in ("astrlink_guard", "model") and is_uuid:
                return True
    return False
