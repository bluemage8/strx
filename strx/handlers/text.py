"""
handlers/text.py — 纯文本凭据/配置类文件的提串。

覆盖：
  - /etc/passwd、/etc/shadow      (unix_passwd)
  - Apache htpasswd               (htpasswd)
  - SQL dump (mysql/postgres/...)  (sql_dump)
  - LDAP LDIF dump
  - 通用 "key=value / user:hash" 凭据行

这类文件的"提串"本质是：按行/分隔符拆字段，识别其中的 hash 或敏感值。
"""

from __future__ import annotations

import re
from typing import List

from .base import Handler, HandlerResult, register
from ..generic import Candidate
from .. import johnfmt

# 常见 hash 前缀（用于判断某字段是不是 hash）
_HASHY = re.compile(
    r"^\$[0-9a-zA-Z]{1,4}\$|^\{[A-Z]+\}|^[0-9a-fA-F]{16,}$|^[0-9a-fA-F]{32,}$|"
    r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^\$2[ayb]\$|^\$1\$|^\$5\$|^\$6\$|"
    r"^\$apr1\$|^[A-Za-z0-9+/]{20,}={0,2}$"
)

# 敏感关键字（值可能是口令/密钥）
_SENS = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|"
    r"credential|auth|private[_-]?key|secret[_-]?key|access[_-]?key|pin)\b"
)


def _read_text(path: str, max_bytes: int = 8 * 1024 * 1024) -> List[str]:
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes)
    except OSError:
        return []
    text = data.decode("utf-8", "ignore")
    return text.splitlines()


@register
class UnixPasswdHandler(Handler):
    name = "unix_passwd"
    formats = ["unix_passwd", "passwd", "shadow"]
    category = "text"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="unix_passwd")
        lines = _read_text(path)
        for ln in lines:
            ln = ln.rstrip("\n")
            if not ln or ln.lstrip().startswith("#"):
                continue
            parts = ln.split(":")
            if len(parts) >= 2:
                user, pw = parts[0], parts[1]
                # /etc/shadow: user:hash:...
                if pw and pw not in ("x", "*", "!") and _HASHY.search(pw):
                    res.john_lines.append(f"{user}:{pw}")
                    self.cand(res, pw, "field", "shadow_hash")
                # /etc/passwd 里偶尔直接是 hash（罕见）
                elif _HASHY.search(pw):
                    self.cand(res, pw, "field", "passwd_field")
            self.cand(res, user, "field", "username")
        res.notes.append(f"解析 {len(lines)} 行；提取 user:hash 供 john 使用")
        return res


@register
class HtpasswdHandler(Handler):
    name = "htpasswd"
    formats = ["htpasswd"]
    category = "text"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="htpasswd")
        lines = _read_text(path)
        n = 0
        for ln in lines:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            if ":" not in ln:
                continue
            user, h = ln.split(":", 1)
            if h:
                res.john_lines.append(f"{user}:{h}")
                self.cand(res, h, "field", "htpasswd_hash")
                n += 1
        res.notes.append(f"htpasswd：提取 {n} 条 user:hash")
        return res


@register
class SqlDumpHandler(Handler):
    name = "sql_dump"
    formats = ["sql_dump", "sql", "mysqldump", "pg_dump"]
    category = "database"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="sql_dump")
        lines = _read_text(path)
        text = "\n".join(lines)
        # 关注包含 password/pass/pwd/token/secret 字样的行
        cred_pat = re.compile(
            r"(?i)(password|passwd|pwd|pass_word|token|secret|api_key|apikey|"
            r"private_key|access_key)")
        hash_in_line = re.compile(r"['\"]([0-9a-fA-F]{16,}|[^'\"]{8,})['\"]")
        for ln in lines:
            if not cred_pat.search(ln):
                continue
            # 提取行内被引号包裹的值
            for m in hash_in_line.finditer(ln):
                val = m.group(1)
                if val and not val.isdigit():
                    self.cand(res, val, "field", "sql_cred")
                    if _HASHY.search(val):
                        res.john_lines.append(val)
            # 也提取 INSERT ... VALUES (...) 里的字符串
            self.cand(res, ln.strip()[:200], "field", "sql_line")
        # INSERT ... VALUES 行里的 hash（bcrypt/crypt 等）通常不含 password 关键字，
        # 且整行会被通用提取器并成一个候选；这里专门从引号值里识别可识别 hash。
        quoted = re.compile(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"")
        seen_hash = set()
        n_hash = 0
        for m in quoted.finditer(text):
            val = m.group(1) if m.group(1) is not None else m.group(2)
            if not val or len(val) < 8 or val.isdigit() or val in seen_hash:
                continue
            # 廉价预筛：仅 $/{ 开头或长 hex 才进入多正则识别
            if not (val[:1] in ("$", "{") or re.fullmatch(r"[0-9a-fA-F]{16,}", val)):
                continue
            seen_hash.add(val)
            if johnfmt.identify_hash(val):
                self.cand(res, val, "field", "sql_hash")
                if val not in res.john_lines:
                    res.john_lines.append(val)
                    n_hash += 1
        res.notes.append(f"SQL dump：提取疑似凭据字段的值（另识别出 {n_hash} 条可识别 hash）")
        return res


@register
class LdifHandler(Handler):
    name = "ldif"
    formats = ["ldif", "ldap"]
    category = "text"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="ldif")
        try:
            with open(path, "rb") as f:
                data = f.read(8 * 1024 * 0x1024 if False else 8 * 1024 * 1024)
        except OSError:
            data = b""
        text = data.decode("utf-8", "ignore")
        # LDIF: attr: value  或  attr: base64value
        attr_pat = re.compile(r"(?im)^([\w-]*(?:password|passwd|pwd|secret|token|key)[\w-]*)\s*:\s*(.+)$")
        for m in attr_pat.finditer(text):
            attr, val = m.group(1), m.group(2).strip()
            self.cand(res, val, "field", f"ldif:{attr}")
            if val and not val.startswith(":"):
                res.john_lines.append(val.lstrip(":{})"))
        res.notes.append("LDIF：提取密码类属性值")
        return res


@register
class GenericTextCredHandler(Handler):
    """兜底：对任意文本文件做"敏感关键字 + hash 形态"扫描。"""
    name = "text_creds"
    formats = ["text", "unknown", "xml", "html", "ini", "conf", "json", "yaml"]
    category = "text"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="text")
        lines = _read_text(path)
        for ln in lines:
            if not ln or ln.lstrip().startswith(("#", "//", ";")):
                continue
            if _SENS.search(ln):
                # 提取 = 或 : 后面的值
                m = re.search(r"[:=]\s*['\"]?([^\s'\"]{3,200})", ln)
                if m:
                    val = m.group(1)
                    self.cand(res, val, "keyword", "text_cred")
                    if _HASHY.search(val):
                        res.john_lines.append(val)
        res.notes.append("通用文本：扫描敏感关键字对应的值")
        return res
