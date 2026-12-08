"""Static PII/Secret rules (Magpie-derived) and tabular Chinese/numeric AMOUNT rules."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True, slots=True)
class StaticRuleMatch:
    start: int
    end: int
    kind: str
    value: str
    detector: str


# ---------------------------------------------------------------------------
# Validation Helpers (checksums, Luhn, email, URL, phone context)
# ---------------------------------------------------------------------------

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"

_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_TOKEN_CH = _ALNUM | frozenset("_-")

_FILE_EXTS = frozenset({
    "jpg", "jpeg", "png", "gif", "webp", "svg", "heic", "heif", "avif", "bmp", "tif", "tiff",
    "ico", "icns", "pdf", "svgz", "apng", "jxl", "psd", "eps", "lottie", "mp4", "m4v", "webm",
    "mkv", "avi", "mp3", "m4a", "wav", "ogg", "flac", "aac", "ttf", "otf", "woff", "woff2",
    "eot", "json", "yaml", "yml", "toml", "xml", "txt", "csv", "tsv", "log", "html", "htm",
    "css", "scss", "less", "js", "mjs", "cjs", "jsx", "ts", "tsx", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "gz", "tgz", "tar", "rar", "7z", "dmg",
})
_SCALE_EXTS = frozenset({"zip", "mov", "md", "map"})
_RE_SCALE = re.compile(r"^[0-9]+(?:\.[0-9]+)?x$")
_DOC_FILES = frozenset({
    "agents.md", "claude.md", "gemini.md", "readme.md", "skill.md",
    "changelog.md", "contributing.md", "license.md", "lessons.md", "todo.md",
    "copilot-instructions.md", "crush.md", "qwen.md", "iflow.md", "warp.md",
})
_LINKER_WORDS = frozenset({"plt", "got", "sec", "iplt", "igot"})

_PHONE_FIELD_WORDS = frozenset({
    "phone", "phones", "mobile", "mobiles", "tel", "telephone", "cell",
    "cellphone", "contact", "contacts", "whatsapp", "sms", "msisdn", "fax",
})
_PHONE_FIELD_MARKS = ("手机", "电话", "電話", "联系", "聯繫", "联络")
_ID_WORDS_BEFORE_PHONE = (
    "order", "id", "uid", "no", "no.", "#", "number", "ticket", "invoice",
    "订单", "订单号", "单号", "编号", "流水号", "工单", "工单号",
    "运单号", "快递单号", "订单编号", "交易号", "序号", "账单号", "id号",
)

_QUANTITY_UNITS = (
    "位", "比特", "字节", "字節", "个", "個", "次", "秒", "毫秒", "分钟", "分鐘",
    "小时", "小時", "天", "年", "bit", "byte", "ms", "sec", "min",
)
_KEY_SEPARATORS = ("为", "為", "是", "：", ":", "=", "は", "는")
_RE_VERSION = re.compile(
    r"^(?:[~^]|[<>=!~]=?|==)?[vV]?\d+(?:\.\d+)+"
    r"(?:[-+._]?(?:(?:alpha|beta|rc|pre|preview|post|dev|canary|next|nightly|snapshot|release|final|ga|stable|build|incubating)\d*|[abcm]\d+|\d+))*$",
    re.IGNORECASE,
)
_RE_TIMESTAMP = re.compile(
    r"^\d{4}-\d{1,2}-\d{1,2}[Tt]\d{1,2}(?::\d{1,2}){0,2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$"
)
_RE_IDENT_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
_RE_LINE_REF = re.compile(r"^L?\d+(?:[-–:]L?\d+)*[.,;:]?$")


def chinese_id_ok(value: str) -> bool:
    """Validate 18-digit Chinese ID card checksum (ISO 7064 Mod 11-2)."""
    if len(value) != 18 or not value[:17].isdigit():
        return False
    total = sum(int(value[i]) * _ID_WEIGHTS[i] for i in range(17))
    return value[17].upper() == _ID_CHECK[total % 11]


_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_CHAR_MAP = {ch: idx for idx, ch in enumerate(_USCC_CHARS)}
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)
_RE_USCC_STRUCT = re.compile(r"^[1-9ANY][0-9A-HJ-NPQRTUWXY]\d{6}[0-9A-HJ-NPQRTUWXY]{10}$")


def uscc_ok(value: str) -> bool:
    """Validate 18-char Chinese Unified Social Credit Code (GB 32100 mod-31)."""
    if len(value) != 18 or not _RE_USCC_STRUCT.match(value):
        return False
    total = 0
    for idx in range(17):
        code = _USCC_CHAR_MAP.get(value[idx])
        if code is None:
            return False
        total += code * _USCC_WEIGHTS[idx]
    check_idx = (31 - (total % 31)) % 31
    return value[17] == _USCC_CHARS[check_idx]


def luhn_ok(value: str) -> bool:
    """Validate 15-19 digit bank card number using the Luhn checksum."""
    digits = [int(ch) for ch in value if "0" <= ch <= "9"]
    if not (15 <= len(digits) <= 19):
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def real_email_ok(value: str) -> bool:
    """Validate email, rejecting git@, example.com, noreply@, @2x.png, and linker symbols."""
    if "@" not in value:
        return False
    local, host = value.rsplit("@", 1)
    if not local or local.endswith("@") or local.lower() == "git":
        return False
    host_l = host.lower()
    if "." not in host_l or host_l.strip(".") != host_l:
        return False
    labels = host_l.split(".")
    if any(not lbl for lbl in labels):
        return False
    if all(lbl in _LINKER_WORDS for lbl in labels):
        return False
    if host_l in _DOC_FILES:
        return False
    dot = host_l.rfind(".")
    ext = host_l[dot + 1 :]
    if ext in _FILE_EXTS or (dot > 0 and ext in _SCALE_EXTS and _RE_SCALE.match(host_l[:dot])):
        return False
    for fake in ("example.com", "example.org", "example.net", "localhost", ".test", ".invalid", ".example"):
        if host_l == fake.lstrip(".") or host_l.endswith(fake):
            return False
    if host_l.startswith("noreply") or "noreply@" in value.lower():
        return False
    return len(ext) >= 2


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


def _email_at(s: str, a: int, b: int) -> bool:
    if a > 0 and s[a - 1] == ".":
        return False
    if b + 1 < len(s) and s[b] == "." and s[b + 1] in _TOKEN_CH:
        return False
    return not _in_userinfo(s, a)


def _hidden_in_url(s: str, a: int, b: int) -> bool:
    pw = s[a:b]
    idx = s[:a].rfind("//")
    if idx < 0 or s[a - 1] != ":":
        return True
    if s[idx + 2 : a - 1] == pw:
        return False
    end = b + 1
    while end < len(s) and s[end] not in " \t\r\n\"'<>`\\)]}":
        end += 1
    if b + 1 > end:
        return True
    for part in re.split(r"[/:\.?#&=;,@]+", s[b + 1 : end]):
        if part == pw:
            return False
    return True


def _in_decimal(s: str, a: int, b: int) -> bool:
    return (a >= 2 and s[a].isdigit() and s[a - 1] == "." and s[a - 2].isdigit()) or (
        b + 1 < len(s) and s[b - 1].isdigit() and s[b] == "." and s[b + 1].isdigit()
    )


def _name_start(s: str, i: int) -> int:
    j = i
    while j > 0:
        ch = s[j - 1]
        if not (ch in _ALNUM or ch in "_.-" or ("\u4e00" <= ch <= "\u9fff")):
            break
        j -= 1
    return j


def _phone_name(name: str) -> bool:
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", name)]
    if any(w in _PHONE_FIELD_WORDS for w in words):
        return True
    return any(m in name for m in _PHONE_FIELD_MARKS)


def _field_name(s: str, a: int) -> tuple[str, str, bool]:
    i = a
    while i > 0 and s[i - 1] in " \t\"'":
        i -= 1
    if i > 0 and s[i - 1] in (":", "=", "："):
        i -= 1
    else:
        return "", "", False
    while i > 0 and s[i - 1] in " \t\"'":
        i -= 1
    j = _name_start(s, i)
    if j == i:
        return "", "", False
    name = s[j:i]
    if len(name) > 6 and any("\u4e00" <= ch <= "\u9fff" for ch in name):
        name = name[-6:]
    prev = ""
    if j >= 2 and s[j - 1] == " " and s[j - 2] != " ":
        prev = s[_name_start(s, j - 1) : j - 1]
    return name, prev, True


def _phone_at(s: str, a: int, b: int) -> bool:
    if _in_decimal(s, a, b):
        return False
    if b - a > 11:
        return True
    name, prev, ok = _field_name(s, a)
    if ok:
        return _phone_name(name) or (bool(prev) and _phone_name(prev)) or name.lower() == "number"
    if a > 0 and s[a - 1] == "#":
        return False
    before = s[max(0, a - 32) : a].rstrip(" \t(\"'“「").lower()
    for cop in ("是", "为", "為"):
        if before.endswith(cop):
            before = before[: -len(cop)].rstrip(" \t")
    for w in _ID_WORDS_BEFORE_PHONE:
        if not before.endswith(w):
            continue
        rest = before[: len(before) - len(w)]
        if rest and ord(w[0]) < 0x80 and (rest[-1].isalnum() or rest[-1] == "_"):
            continue
        if w in ("no", "no.", "number"):
            rest = rest.rstrip(" ")
            tail = rest[_name_start(rest, len(rest)) :]
            if _phone_name(tail):
                return True
        return False
    return True


def _not_a_variable(v: str) -> bool:
    if not v or v[0] in "$%{<[*":
        return False
    return v.strip("*xX.") != ""


def _not_a_slug(v: str) -> bool:
    if any("A" <= ch <= "Z" for ch in v):
        return True
    trimmed = v[3:] if v.startswith("sk-") else v
    if all(ch in "-_0123456789abcdef" for ch in trimmed):
        return True
    return any(len(part) >= 16 for part in re.split(r"[-_]", v))


def _secret_value(v: str) -> bool:
    if not _not_a_variable(v) or v.startswith("process.env") or v.startswith("os."):
        return False
    return any(ch.isdigit() for ch in v) and any(ch.isalpha() and ord(ch) < 128 for ch in v)


def _not_code(s: str, a: int, b: int) -> bool:
    v = s[a:b]
    if not _RE_IDENT_PATH.match(v):
        return True
    rest = s[b:].lstrip(" \t")
    if rest.startswith("("):
        return False
    if (a > 0 and s[a - 1] in ("'", '"')) or not s[:a].rstrip(" \t").endswith(":"):
        return True
    return rest == "" or rest[0] not in ";,)}]|?&<>"


def _field_at(s: str, a: int, b: int) -> bool:
    if not _not_code(s, a, b):
        return False
    v = s[a:b]
    if v.startswith("="):
        return False
    if _RE_LINE_REF.match(v) or _RE_VERSION.match(v) or _RE_TIMESTAMP.match(v):
        return False
    if v.startswith(("~/", "./", "../")):
        return False
    return True


def _key_at(s: str, a: int, b: int) -> bool:
    v = s[a:b]
    if _RE_VERSION.match(v) or _RE_TIMESTAMP.match(v) or v.startswith(("~/", "./", "../")):
        return False
    if not _not_a_variable(v):
        return False
    has_ascii_letter = any("a" <= ch.lower() <= "z" for ch in v)
    if has_ascii_letter and (any(ch.isdigit() for ch in v) or len(v) >= 16):
        return True
    if len(v) < 6 or not v.isdigit():
        return False
    before = s[:a].rstrip(" \t\"'“「\\")
    after = s[b:].lstrip(" \t")
    return any(before.endswith(sep) for sep in _KEY_SEPARATORS) and not any(
        after.startswith(unit) for unit in _QUANTITY_UNITS
    )


def _public_ipv4_at(s: str, a: int, b: int) -> bool:
    if a > 0 and s[a - 1] in (".", "_", "-", "=", "~", "^") or (a > 0 and s[a - 1] in _ALNUM):
        return False
    if b < len(s) and (s[b] in _ALNUM or s[b] in ("_", "-") or (s[b] == "." and b + 1 < len(s) and s[b + 1].isdigit())):
        return False
    before = s[max(0, a - 16) : a].rstrip(" \t:=\"'").lower()
    if any(before.endswith(w) for w in ("version", "ver", "release", "build", "rev", "版本")):
        return False
    try:
        ip = ipaddress.IPv4Address(s[a:b])
    except ValueError:
        return False
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)


# ---------------------------------------------------------------------------
# Tabular & Chinese/Arabic AMOUNT Rules
# ---------------------------------------------------------------------------

_NON_MONEY_UNIT_RE = re.compile(
    r"^(?:[ \t]*(?:个|個|人|名|位|次|条|條|行|件|台|套|份|张|張|只|颗|顆|片|家|户|戶|"
    r"天|年|月|日|周|小时|小時|分钟|分鐘|秒|米|公里|千米|克|千克|公斤|吨|噸|升|毫升|"
    r"字节|字節|位|比特|倍|%|％|页|頁|篇|字|词|詞|句|题|題|种|種|类|類|项|項|步|层|層|"
    r"KB|MB|GB|TB|kb|mb|gb|tb|km|kg|mm|cm|m|px|ms|Hz|kHz|MHz|GHz|fps|tokens?))(?![A-Za-z])"
)

_AMOUNT_CUES = (
    "金额", "总价", "单价", "价格", "报价", "回款", "收款", "付款", "打款", "转账",
    "借款", "贷款", "欠款", "尾款", "定金", "预付", "实付", "应付", "应收", "预算",
    "费用", "学费", "房租", "租金", "赔偿", "违约金", "罚款", "奖励", "奖金", "补贴",
    "津贴", "薪资", "工资", "月薪", "年薪", "底薪", "周薪", "日薪", "起薪", "薪水",
    "收入", "营收", "利润", "成本", "开支", "支出", "成交", "合同", "标价", "售价",
    "原价", "折后", "合计", "共计", "总计", "充值", "提现", "余额", "额度", "注册资本",
    "salary", "wage", "pay", "price", "cost", "amount", "budget", "quote", "fee", "bonus",
)

_RE_CURRENCY_PREFIX_AMOUNT = re.compile(
    r"(?:(?:[￥¥$€£]|HK\$|US\$|RMB|CNY|USD|EUR|GBP|HKD|JPY|人民币|美元|港币|欧元|英镑)[ \t]*)"
    r"\d{1,3}(?:,\d{3})*(?:\.\d+)?(?:[ \t]*(?:万|萬|亿|億|千|仟|k|K|w|W)?(?:元|圆|圓|块)?)|"
    r"(?:(?:[￥¥$€£]|HK\$|US\$|RMB|CNY|USD|EUR|GBP|HKD|JPY)[ \t]*)\d+(?:\.\d+)?(?:[ \t]*(?:万|萬|亿|億|k|K|w|W)?(?:元|圆|圓|块)?)"
)

_RE_ARABIC_UNIT_AMOUNT = re.compile(
    r"(?<![\dA-Za-z.])\d{1,3}(?:,\d{3})*(?:\.\d+)?[ \t]*(?:万元|亿元|萬元|億元|万|萬|亿|億|元|圆|圓)(?![A-Za-z\d])|"
    r"(?<![\dA-Za-z.])\d+(?:\.\d+)?[ \t]*(?:万元|亿元|萬元|億元|万|萬|亿|億|元|圆|圓)(?![A-Za-z\d])"
)

_RE_SHORT_KW_AMOUNT = re.compile(r"(?<![A-Za-z0-9.])\d+(?:\.\d+)?[kKwW](?![A-Za-z0-9])")

_ZH_NUM_CHARS = "零一二三四五六七八九十百千万亿两壹贰叁肆伍陆柒捌玖拾佰仟萬億点"
_RE_ZH_AMOUNT = re.compile(
    rf"[{_ZH_NUM_CHARS}]{{2,}}(?:[元圆圓块整])?"
)
_ZH_SCALE_CHARS = frozenset("十百千万亿拾佰仟萬億元圆圓块")
_ZH_IDIOM_BLACKLIST = frozenset({
    "万一", "千万", "成千上万", "千方百计", "十万火急", "百般", "一万", "一亿",
    "十万", "百万", "千万不要", "万分", "万万", "一百分", "百分之", "第一",
    "万全", "万幸", "万岁", "万事", "万物", "万年", "千里", "万里", "千古", "千秋",
    "百年", "百货", "十全", "十分", "十二分", "十万八千里",
})


def _amount_currency_ok(s: str, a: int, b: int) -> bool:
    if _NON_MONEY_UNIT_RE.match(s[b:]):
        return False
    return True


def _amount_arabic_unit_ok(s: str, a: int, b: int) -> bool:
    v = s[a:b]
    if _NON_MONEY_UNIT_RE.match(s[b:]):
        return False
    # Exclude calendar dates like 2026年, or standalone "1万" followed by non-money context if obvious.
    if v.endswith("元") and b < len(s) and s[b] in "朝代史年宵素件":
        return False
    return True


def _amount_zh_ok(s: str, a: int, b: int) -> bool:
    v = s[a:b]
    if v in _ZH_IDIOM_BLACKLIST:
        return False
    if any(idiom in v for idiom in ("万一", "千万不要", "成千上万", "千方百计", "十万火急", "十万八千里", "百分之")):
        return False
    if not any(ch in _ZH_SCALE_CHARS for ch in v):
        return False
    # Require either a currency suffix (元/圆/块) OR a high-value unit (万/亿/千/百) with >= 2 digits/scales.
    has_big_scale = any(ch in "万萬亿億元圆圓块" for ch in v)
    if not has_big_scale:
        return False
    # Reject bare "百万" / "千万" / "十万" / "一万" unless followed by another numeral/元 or cued as money.
    if v in {"十万", "百万", "千万", "一万", "两万", "一亿", "十亿"}:
        before = s[max(0, a - 16) : a].lower()
        if not any(cue in before for cue in _AMOUNT_CUES) and not any(v_cue in before for v_cue in ("谈", "给", "付", "收", "赚", "赔", "花", "借", "欠", "报", "开")):
            return False
    if _NON_MONEY_UNIT_RE.match(s[b:]):
        return False
    # Avoid matching inside longer Chinese words like "万事如意" or "东方"
    if a > 0 and s[a - 1] == "第":
        return False
    return True


def _amount_kw_ok(s: str, a: int, b: int) -> bool:
    if _NON_MONEY_UNIT_RE.match(s[b:]):
        return False
    window_before = s[max(0, a - 24) : a].lower()
    window_after = s[b : min(len(s), b + 16)].lower()
    if any(cue in window_before for cue in _AMOUNT_CUES) or any(cue in window_after for cue in _AMOUNT_CUES):
        return True
    # Also allow range like "25k-35k" if first half was cued, or currency symbol right before.
    if window_before.rstrip().endswith(("￥", "¥", "$", "€", "£", "-", "~", "～")):
        # For dash range like "25k-35k", check slightly further back for salary cue.
        far_before = s[max(0, a - 40) : a].lower()
        return any(cue in far_before for cue in _AMOUNT_CUES) or any(
            sym in window_before for sym in ("￥", "¥", "$", "€", "£")
        )
    return False


# ---------------------------------------------------------------------------
# Compiled Rule Table
# ---------------------------------------------------------------------------

_SECRET_NAMES_PATTERN = (
    r"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential"
)
_CJK_PASS_NAMES = r"密码|密碼|口令|PIN码|PIN碼|PIN 码|安全码|安全碼|パスワード|暗証番号|비밀번호|암호|비번"
_CJK_KEY_NAMES = (
    r"密钥|密鑰|秘钥|秘鑰|私钥|私鑰|金钥|金鑰|令牌|权杖|權杖|授权码|授權碼|"
    r"秘密鍵|トークン|シークレット|APIキー|アクセスキー|토큰|비밀키|API 키|API키"
)
_IDENT_CODE_NAMES = (
    r"(?:触发)?机关代码|(?:行政)?区划代码|行政区划|组织机构代码|机构代码|"
    r"org[_-]?code|agency[_-]?code|region[_-]?code|area[_-]?code|division[_-]?code"
)
_SECRET_CH = r"[A-Za-z0-9_\-./+=~!@#%^&*]"


@dataclass(frozen=True, slots=True)
class _RuleDef:
    kind: str
    detector: str
    pattern: re.Pattern[str]
    group: int = 0
    bound: frozenset[str] = frozenset()
    ok: Callable[[str], bool] | None = None
    at: Callable[[str, int, int], bool] | None = None


_RULES: tuple[_RuleDef, ...] = (
    _RuleDef(
        kind="PRIVATE_KEY",
        detector="static_rule",
        pattern=re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
        bound=_TOKEN_CH,
        ok=_not_a_slug,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"[a-z]{2,4}_sk_[A-Za-z0-9_-]{20,}"),
        bound=_TOKEN_CH,
        ok=_secret_value,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"ark-[A-Za-z0-9][A-Za-z0-9_-]{15,}"),
        bound=_TOKEN_CH,
        ok=_secret_value,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,})"),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"xox[abposr]-[0-9A-Za-z-]{10,}"),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        bound=_ALNUM,
    ),
    _RuleDef(
        kind="API_KEY",
        detector="static_rule",
        pattern=re.compile(
            r"(?:hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|"
            r"pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"
        ),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="TOKEN",
        detector="static_rule",
        pattern=re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        bound=_TOKEN_CH,
    ),
    _RuleDef(
        kind="PASSWORD",
        detector="static_rule",
        pattern=re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/?#\"'<>]*:([^\s@/?#\"'<>]{3,})@"),
        group=1,
        ok=_not_a_variable,
        at=_hidden_in_url,
    ),
    _RuleDef(
        kind="SECRET",
        detector="static_rule",
        pattern=re.compile(
            rf"(?i)[A-Za-z0-9_.-]*(?:{_SECRET_NAMES_PATTERN})[A-Za-z0-9_.-]*(?:\\?[\"'])?[ \t]*[:=][ \t]*(?:\\?[\"'])?({_SECRET_CH}{{8,}})"
        ),
        group=1,
        ok=_secret_value,
        at=_field_at,
    ),
    _RuleDef(
        kind="SECRET",
        detector="static_rule",
        pattern=re.compile(r"(?im)^[ \t]*(?:authorization|cookie)[ \t]*:[ \t]*(\S[^\r\n]{7,})"),
        group=1,
        ok=_not_a_variable,
    ),
    _RuleDef(
        kind="PASSWORD",
        detector="static_rule",
        pattern=re.compile(
            rf"(?i)(?:{_CJK_PASS_NAMES})[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|は[ \t]*|는[ \t]*)?(?:\\?[\"“「'])?({_SECRET_CH}{{3,63}}[A-Za-z0-9_\-/+=~!@#%^&*])"
        ),
        group=1,
        ok=_not_a_variable,
    ),
    _RuleDef(
        kind="SECRET",
        detector="static_rule",
        pattern=re.compile(
            rf"(?i)(?:{_CJK_KEY_NAMES})[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|は[ \t]*|는[ \t]*)?(?:\\?[\"“「'])?({_SECRET_CH}{{3,63}}[A-Za-z0-9_\-/+=~!@#%^&*])"
        ),
        group=1,
        at=_key_at,
    ),
    _RuleDef(
        kind="EMAIL",
        detector="static_rule",
        pattern=re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
        bound=_ALNUM | frozenset("_%+-"),
        ok=real_email_ok,
        at=_email_at,
    ),
    _RuleDef(
        kind="ID_CARD",
        detector="static_rule",
        pattern=re.compile(r"[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"),
        bound=_ALNUM,
        ok=chinese_id_ok,
    ),
    _RuleDef(
        kind="IDENTIFIER",
        detector="static_rule",
        pattern=re.compile(r"[1-9ANY][0-9A-HJ-NPQRTUWXY]\d{6}[0-9A-HJ-NPQRTUWXY]{10}"),
        bound=_ALNUM,
        ok=uscc_ok,
    ),
    _RuleDef(
        kind="IDENTIFIER",
        detector="static_rule",
        pattern=re.compile(r"SC\d{14}"),
        bound=_ALNUM,
    ),
    _RuleDef(
        kind="IDENTIFIER",
        detector="static_rule",
        pattern=re.compile(
            rf"(?i)(?:{_IDENT_CODE_NAMES})(?:\\?[\"'])?(?:[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)|[ \t]+)(?:\\?[\"“「'])?(\d{{6}})(?!\d)"
        ),
        group=1,
        bound=_ALNUM,
    ),
    _RuleDef(
        kind="PHONE",
        detector="static_rule",
        pattern=re.compile(r"(?:\+?86[- ]?)?1[3-9]\d{9}"),
        bound=_ALNUM,
        at=_phone_at,
    ),
    _RuleDef(
        kind="BANK_CARD",
        detector="static_rule",
        pattern=re.compile(r"[3-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?"),
        bound=_ALNUM,
        ok=luhn_ok,
    ),
    # Tabular & Chinese/Arabic AMOUNT rules
    _RuleDef(
        kind="AMOUNT",
        detector="amount",
        pattern=_RE_CURRENCY_PREFIX_AMOUNT,
        at=_amount_currency_ok,
    ),
    _RuleDef(
        kind="AMOUNT",
        detector="amount",
        pattern=_RE_ARABIC_UNIT_AMOUNT,
        at=_amount_arabic_unit_ok,
    ),
    _RuleDef(
        kind="AMOUNT",
        detector="amount",
        pattern=_RE_ZH_AMOUNT,
        at=_amount_zh_ok,
    ),
    _RuleDef(
        kind="AMOUNT",
        detector="amount",
        pattern=_RE_SHORT_KW_AMOUNT,
        at=_amount_kw_ok,
    ),
)

_IP_RULE = _RuleDef(
    kind="IP",
    detector="static_rule",
    pattern=re.compile(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"),
    at=_public_ipv4_at,
)


def scan_static_and_amount_rules(
    text: str,
    *,
    include_public_ip: bool = False,
) -> list[StaticRuleMatch]:
    """Run Layer 2 static PII/Secret rules and tabular Chinese/numeric AMOUNT rules."""
    if not text or len(text) < 2:
        return []
    rules = _RULES + ((_IP_RULE,) if include_public_ip else ())
    results: list[StaticRuleMatch] = []
    for rule in rules:
        for match in rule.pattern.finditer(text):
            a, b = match.span(rule.group)
            if a < 0 or b <= a:
                continue
            if rule.bound:
                if (a > 0 and text[a - 1] in rule.bound) or (b < len(text) and text[b] in rule.bound):
                    continue
            val = text[a:b]
            if rule.ok is not None and not rule.ok(val):
                continue
            if rule.at is not None and not rule.at(text, a, b):
                continue
            results.append(
                StaticRuleMatch(
                    start=a,
                    end=b,
                    kind=rule.kind,
                    value=val,
                    detector=rule.detector,
                )
            )
    return results
