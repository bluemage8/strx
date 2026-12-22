"""
generic.py — 通用提串引擎（对任意文件生效）。

借鉴 john 各 *2john 工具"从二进制里抠出可用片段"的思路，但做成与格式无关的
通用层。包含多种互补的提取器：

  A. 字节级字符串
     - ASCII 连续可打印串（等价 strings）
     - UTF-16LE / UTF-16BE 连续串（等价 strings -el / -eb）
     - UTF-8 多字节可打印串
  B. 编码块
     - Base64 串检测 + 解码后再提串（可挖出被编码/混淆的内容）
     - 十六进制串检测 + 解码后再提串
  C. 结构化模式
     - 邮箱、URL、IPv4、MAC、类信用卡号、电话、Windows 路径、注册表键等
  D. 关键字上下文
     - password/pwd/secret/token/api_key/credential 等键后面的值
  E. 候选分析
     - 字符集类别、长度、香农熵、是否像 hash/密钥
     - 去重 + 排序 + 过滤（最小长度/最大长度/字符集/熵阈值）

所有提取器都接受 bytes，返回带 offset 与 source 标记的候选，便于溯源。
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 字符集工具
# ---------------------------------------------------------------------------

PRINTABLE_ASCII = bytes(range(0x20, 0x7F)) + b"\t"
_ASCII_SET = set(PRINTABLE_ASCII)


def _charset_label(s: str) -> str:
    """返回字符集类别标记，如 'ldLs'（小写/数字/大写/符号）。"""
    lab = []
    if any(c.islower() for c in s):
        lab.append("l")
    if any(c.isupper() for c in s):
        lab.append("L")
    if any(c.isdigit() for c in s):
        lab.append("d")
    if any(not c.isalnum() for c in s):
        lab.append("s")
    return "".join(lab) or "?"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    ent = 0.0
    for cnt in freq.values():
        p = cnt / n
        ent -= p * math.log2(p)
    return ent


# ---------------------------------------------------------------------------
# 候选对象
# ---------------------------------------------------------------------------

@dataclass
class Candidate:
    value: str
    source: str            # ascii / utf16le / utf16be / utf8 / base64 / hex / pattern / keyword / field
    offset: int = -1
    detail: str = ""       # 例如 pattern 类型、关键字名
    length: int = 0
    # 熵/字符集惰性计算（避免对百万级候选逐个做 Python 字符循环）
    _charset: Optional[str] = field(default=None, repr=False, compare=False)
    _entropy: Optional[float] = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        if not self.length:
            self.length = len(self.value)

    @property
    def charset(self) -> str:
        if self._charset is None:
            self._charset = _charset_label(self.value)
        return self._charset

    @property
    def entropy(self) -> float:
        if self._entropy is None:
            self._entropy = shannon_entropy(self.value)
        return self._entropy

    def looks_like_hash(self) -> bool:
        v = self.value
        # 长度预筛（hash 长度固定），避免对任意串做多次正则
        if len(v) not in (32, 40, 56, 64, 96, 128):
            return False
        if re.fullmatch(r"[0-9a-fA-F]+", v):
            return True
        return False

    def to_dict(self):
        return {
            "value": self.value, "source": self.source, "offset": self.offset,
            "detail": self.detail, "charset": self.charset,
            "entropy": round(self.entropy, 3), "length": self.length,
        }


# ---------------------------------------------------------------------------
# A. 字节级字符串提取
# ---------------------------------------------------------------------------

def extract_ascii(data: bytes, min_len: int = 4,
                  start: int = 0, end: Optional[int] = None) -> Iterator[Candidate]:
    """扫描 ASCII 连续可打印串（正则实现，C 速度）。"""
    if end is None:
        end = len(data)
    seg = data[start:end]
    # [\x20-\x7e] 可打印 ASCII + \x09 制表符；{min_len,} 取极长游程
    pat = re.compile(rb"[\x20-\x7e\x09]{%d,}" % max(min_len, 1))
    for m in pat.finditer(seg):
        s = m.group(0).decode("ascii", "ignore")
        if s:
            yield Candidate(s, "ascii", start + m.start())


_UTF16LE_PAT_CACHE = {}
_UTF16BE_PAT_CACHE = {}


def extract_utf16(data: bytes, min_len: int = 4, little: bool = True) -> Iterator[Candidate]:
    """扫描 UTF-16 串（正则实现）。little=True 为 LE（字符低字节在前）。"""
    ml = max(min_len, 1)
    if little:
        pat = _UTF16LE_PAT_CACHE.get(ml)
        if pat is None:
            pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % ml)
            _UTF16LE_PAT_CACHE[ml] = pat
    else:
        pat = _UTF16BE_PAT_CACHE.get(ml)
        if pat is None:
            pat = re.compile(rb"(?:\x00[\x20-\x7e]){%d,}" % ml)
            _UTF16BE_PAT_CACHE[ml] = pat
    for m in pat.finditer(data):
        raw = m.group(0)
        if little:
            chars = raw[0::2]      # 取每个字符的低字节
        else:
            chars = raw[1::2]
        try:
            s = chars.decode("ascii")
        except Exception:
            continue
        if s:
            yield Candidate(s, "utf16le" if little else "utf16be", m.start())


# UTF-8 多字节文本：以"完整多字节序列"为锚点的正则。
# 线性扫描，只匹配含多字节的游程；纯 ASCII 游程交给 extract_ascii，避免重复。
_MB = (rb"(?:[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}"
       rb"|[\xf0-\xf4][\x80-\xbf]{3})")
_UTF8_MB_PAT = re.compile(_MB + rb"(?:[\x09\x20-\x7e]|" + _MB + rb")*")


def extract_utf8(data: bytes, min_len: int = 4) -> Iterator[Candidate]:
    """扫描 UTF-8 多字节可打印串（多字节锚定正则，兼容中文等多字节文本）。

    纯 ASCII 游程已由 extract_ascii 覆盖；此处只匹配"以完整多字节序列开头"
    的游程，避免对百万级纯 ASCII 游程重复解码/建对象。最小长度交给全局过滤。
    """
    for m in _UTF8_MB_PAT.finditer(data):
        try:
            s = m.group(0).decode("utf-8")
        except Exception:
            continue
        # C 速度门控：须含非 ASCII（多字节文本）且全部可打印（滤除二进制垃圾）
        if s and not s.isascii() and s.isprintable():
            yield Candidate(s, "utf8", m.start())




# ---------------------------------------------------------------------------
# B. 编码块提取
# ---------------------------------------------------------------------------

_B64_RE = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
# 扁平 hex 正则（比 (?:..{2}){16,} 分组重复更快）；32 hex 字符起
_HEX_RE = re.compile(rb"[0-9a-fA-F]{32,}")


def _import_base64():
    try:
        import base64
        return base64
    except Exception:
        return None


def extract_base64(data: bytes, min_len: int = 16,
                   decode_strings: bool = True) -> Iterator[Candidate]:
    """找 Base64 串；可选地把解码结果再提串（挖隐藏内容）。"""
    b64 = _import_base64()
    for m in _B64_RE.finditer(data):
        raw = m.group(0)
        if len(raw) < min_len:
            continue
        try:
            s = raw.decode("ascii")
        except Exception:
            continue
        yield Candidate(s, "base64", m.start(), detail="b64raw")
        if decode_strings and b64 is not None:
            try:
                pad = (-len(raw)) % 4
                dec = b64.b64decode(raw + b"=" * pad, validate=False)
            except Exception:
                continue
            # 解码结果若主要是可打印/高熵，则再提一次串
            printable_ratio = sum(1 for c in dec if c in _ASCII_SET) / max(len(dec), 1)
            if printable_ratio > 0.7 or shannon_entropy(dec.decode("latin-1")) > 3.5:
                for sub in extract_ascii(dec, min_len=4):
                    sub.source = "base64"
                    sub.offset = m.start()
                    sub.detail = "b64dec"
                    yield sub


def extract_hex(data: bytes, min_pairs: int = 16) -> Iterator[Candidate]:
    """找连续十六进制串并解码。"""
    import binascii
    for m in _HEX_RE.finditer(data):
        raw = m.group(0)
        if len(raw) < min_pairs * 2:
            continue
        if len(raw) % 2:          # 截成偶长以便 unhexlify
            raw = raw[:-1]
        try:
            s = raw.decode("ascii")
        except Exception:
            continue
        yield Candidate(s, "hex", m.start(), detail="hexraw")
        try:
            dec = binascii.unhexlify(raw)
        except Exception:
            continue
        for sub in extract_ascii(dec, min_len=4):
            sub.source = "hex"
            sub.offset = m.start()
            sub.detail = "hexdec"
            yield sub


# ---------------------------------------------------------------------------
# C. 结构化模式
# ---------------------------------------------------------------------------

PATTERNS = {
    "email": re.compile(rb"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    # 负面字符类排除控制字符（\x00-\x1f\x7f），避免匹配压缩/二进制数据里的噪声
    "url": re.compile(rb"(?:https?|ftp)://[^\x00-\x1f\x7f\s'\"<>{}|\\^`]+"),
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "mac": re.compile(rb"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    # Windows 路径：单个反斜杠（raw 串里 \\ = 正则转义的一个字面反斜杠）
    "win_path": re.compile(rb"[A-Za-z]:\\[^\x00-\x1f\x7f\r\n<>|]{3,}"),
    "uuid": re.compile(rb"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    "jwt": re.compile(rb"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"),
    "bitcoin": re.compile(rb"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b"),
    "ethereum": re.compile(rb"\b0x[0-9a-fA-F]{40}\b"),
    # 注：信用卡号正则 (?:\d[ -]?){13,19} 在数字密集数据上会灾难性回溯，已移除。
}


def extract_patterns(data: bytes) -> Iterator[Candidate]:
    for name, rx in PATTERNS.items():
        for m in rx.finditer(data):
            try:
                s = m.group(0).decode("ascii", "ignore")
            except Exception:
                continue
            if not s:
                continue
            if name == "win_path":
                # 去噪：压缩/二进制数据里 "X:\" + 随机短串 很多；
                # 真实路径在盘符后还应再有分隔符或带扩展名的尾段。
                rest = s[3:]                      # 跳过 "X:\"
                if not (("\\" in rest) or ("/" in rest)
                        or re.search(r"\.[A-Za-z0-9]{1,5}$", s)):
                    continue
            yield Candidate(s, "pattern", m.start(), detail=name)


# ---------------------------------------------------------------------------
# D. 关键字上下文（password=... 之类的值）
# ---------------------------------------------------------------------------

# 大小写敏感（调用方先对数据 lower()，比 (?i) 快约 2.4 倍）
_KEYWORD = re.compile(
    rb"\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|"
    rb"credential|credentials|auth|private[_-]?key|secret[_-]?key|access[_-]?key|"
    rb"pin|otp|salt|hash)\b"
    rb"\s*[:=]\s*"
    rb"([\"']?)([^\s\"',;}{\])>]{3,120})\2"
)


def extract_keyword_values(data: bytes) -> Iterator[Candidate]:
    # 先整体 lower()（C 速度，仅 ASCII 字母变小写，长度/偏移不变），
    # 再用大小写敏感正则扫描；值按偏移回原 data 提取以保留原始大小写。
    lowered = data.lower()
    for m in _KEYWORD.finditer(lowered):
        key = m.group(1).decode("ascii", "ignore")
        try:
            vs, ve = m.span(3)
        except Exception:
            continue
        val = data[vs:ve]
        try:
            s = val.decode("utf-8", "ignore")
        except Exception:
            continue
        if s and not s.isspace():
            yield Candidate(s, "keyword", m.start(), detail=key)


# ---------------------------------------------------------------------------
# 汇总 + 过滤 + 去重
# ---------------------------------------------------------------------------

@dataclass
class ExtractOptions:
    min_len: int = 4
    max_len: int = 4096
    do_utf16le: bool = True
    do_utf16be: bool = True
    do_utf8: bool = True
    do_base64: bool = True
    do_hex: bool = True
    do_patterns: bool = True
    do_keywords: bool = True
    min_entropy: float = 0.0
    max_entropy: float = 8.0
    require_charset: Optional[str] = None   # 如要求含数字 "d"
    dedup: bool = True
    chunk_size: int = 1 << 20               # 1 MiB
    chunk_overlap: int = 1 << 16            # 64 KiB


def _passes_filters(c: Candidate, opt: ExtractOptions) -> bool:
    if c.length < opt.min_len or c.length > opt.max_len:
        return False
    # 仅在用户显式设置熵过滤时才计算熵（惰性，避免全量候选触发）
    if opt.min_entropy > 0.0 or opt.max_entropy < 8.0:
        if c.entropy < opt.min_entropy or c.entropy > opt.max_entropy:
            return False
    if opt.require_charset and not set(opt.require_charset) <= set(c.charset):
        return False
    # 丢弃纯空白/纯控制
    if not c.value.strip():
        return False
    return True


def extract_all(data: bytes, opt: Optional[ExtractOptions] = None) -> List[Candidate]:
    """对整段 bytes 运行所有提取器，返回过滤+去重后的候选列表。

    提取器均为正则实现（C 速度），直接作用于全量 data，无需分块。
    """
    opt = opt or ExtractOptions()
    out: List[Candidate] = []

    if opt.do_utf8:
        out.extend(extract_utf8(data, opt.min_len))
    out.extend(extract_ascii(data, opt.min_len))
    if opt.do_utf16le:
        out.extend(extract_utf16(data, opt.min_len, little=True))
    if opt.do_utf16be:
        out.extend(extract_utf16(data, opt.min_len, little=False))

    if opt.do_base64:
        out.extend(extract_base64(data, 16))
    if opt.do_hex:
        out.extend(extract_hex(data))
    if opt.do_patterns:
        out.extend(extract_patterns(data))
    if opt.do_keywords:
        out.extend(extract_keyword_values(data))

    # 过滤
    out = [c for c in out if _passes_filters(c, opt)]

    # 去重（保留信息最丰富的：优先 keyword/pattern，其次长度/熵）
    if opt.dedup:
        seen = {}
        prio = {"keyword": 0, "pattern": 1, "field": 2, "utf16le": 3, "utf16be": 3,
                "utf8": 4, "base64": 5, "hex": 6, "ascii": 7}
        for c in out:
            key = c.value
            prev = seen.get(key)
            if prev is None or prio.get(c.source, 9) < prio.get(prev.source, 9):
                seen[key] = c
        out = list(seen.values())

    # 排序：先按 source 优先级，再按长度降序（不用熵，避免触发全量惰性计算）
    prio = {"keyword": 0, "pattern": 1, "field": 2, "utf16le": 3, "utf16be": 3,
            "utf8": 4, "base64": 5, "hex": 6, "ascii": 7}
    out.sort(key=lambda c: (prio.get(c.source, 9), -c.length))
    return out

