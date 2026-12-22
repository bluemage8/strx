"""
handlers/databases.py — 数据库提串：SQLite（及通用 DB 文件）。

SQLite 是纯标准库可解析的。对"提串"而言，重点是：
  - 列出表/列结构
  - 提取所有文本值（常含口令、token、密钥、邮箱等）
  - 识别疑似 hash 的值
对无法解析的 DB（如 BerkeleyDB/MySQL），回退到通用提串。
"""

from __future__ import annotations

import os
import re
import sqlite3
from typing import List

from .base import Handler, HandlerResult, register
from .. import johnfmt


@register
class SqliteHandler(Handler):
    name = "sqlite"
    formats = ["sqlite", "sqlite3", "db"]
    category = "database"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="sqlite")
        try:
            conn = sqlite3.connect(path)
            cur = conn.cursor()
            cur.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table','view')")
            tables = cur.fetchall()
            res.fields["tables"] = [t[0] for t in tables]
            self.cand(res, "sqlite_db", "field", "container")

            hash_re = re.compile(r"^[0-9a-fA-F]{16,}$|^\$[0-9a-zA-Z]{1,4}\$|^\{[A-Z]+\}")
            for tname, _ttype in tables:
                safe = tname.replace('"', '""')
                try:
                    cur.execute(f'PRAGMA table_info("{safe}")')
                    cols = cur.fetchall()
                    colnames = [c[1] for c in cols]
                    res.fields.setdefault("schema", {})[tname] = colnames
                except Exception:
                    continue
                try:
                    cur.execute(f'SELECT * FROM "{safe}" LIMIT 5000')
                    rows = cur.fetchall()
                except Exception:
                    continue
                for row in rows:
                    for val in row:
                        if isinstance(val, (bytes, bytearray)):
                            continue
                        if isinstance(val, str) and val.strip():
                            v = val.strip()
                            self.cand(res, v, "field", f"sqlite:{tname}")
                            if hash_re.search(v) or johnfmt.is_probably_hash(v):
                                res.john_lines.append(v)
                        elif isinstance(val, (int, float)):
                            pass
            conn.close()
            res.notes.append(f"SQLite：{len(tables)} 张表；提取文本值并识别疑似 hash。")
        except Exception as e:
            res.notes.append(f"SQLite 解析失败（可能非 SQLite 或损坏）: {e}")
        return res


@register
class GenericDbHandler(Handler):
    """其他数据库文件（MySQL/PostgreSQL dump 之外的二进制 DB）兜底。"""
    name = "generic_db"
    formats = ["mysql", "postgres", "mssql", "oracle", "berkeleydb", "leveldb"]
    category = "database"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="db")
        res.notes.append("数据库文件：依赖通用提串提取其中的字符串/凭据。")
        return res
