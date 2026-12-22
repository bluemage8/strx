"""
handlers/base.py — 格式专属处理器的基类与注册机制。

每个 Handler 针对一类文件格式：
  - match(detection, path, head) -> bool  判断是否处理
  - extract(path, head) -> HandlerResult  做结构化提串

HandlerResult 汇总：
  - john_lines : list[str]  john 兼容输入行（可直接喂给 john）
  - fields     : dict       结构化字段（salt/迭代次数/内部文件名等）
  - candidates : list[Candidate]  并入通用提串的候选
  - notes      : list[str]  人类可读说明
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from ..generic import Candidate


@dataclass
class HandlerResult:
    handler: str = ""
    format: str = ""
    john_lines: List[str] = field(default_factory=list)
    fields: Dict[str, object] = field(default_factory=dict)
    candidates: List[Candidate] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def merge(self, other: "HandlerResult"):
        self.john_lines.extend(other.john_lines)
        self.fields.update(other.fields)
        self.candidates.extend(other.candidates)
        self.notes.extend(other.notes)


class Handler:
    name: str = "base"
    formats: List[str] = []          # 处理的 detect().format 值（前缀匹配）
    category: str = ""

    def match(self, fmt: str, path: str, head: bytes) -> bool:
        """fmt 为 detect 得到的格式字符串（可能含 '/' 子类型，如 'zip/docx'）。
        匹配规则：与某个 formats 精确相等，或作为 '/' 分段之一精确相等。
        （不用子串包含，避免 'passwd' 误配 'htpasswd'、'sql' 误配 'sqlite'。）"""
        if not fmt:
            return False
        segments = fmt.split("/")
        for f in self.formats:
            if fmt == f or f in segments:
                return True
        return False

    def extract(self, path: str, head: bytes, data: Optional[bytes] = None) -> HandlerResult:
        raise NotImplementedError

    # 便捷方法
    def note(self, res: HandlerResult, msg: str):
        res.notes.append(msg)

    def cand(self, res: HandlerResult, value: str, source: str = "field",
             detail: str = "", offset: int = -1):
        if value:
            res.candidates.append(Candidate(value, source, offset, detail))


_REGISTRY: List[object] = []


def register(handler):
    """装饰器：注册一个 Handler（存类，使用时再实例化，避免导入期副作用）。"""
    _REGISTRY.append(handler)
    return handler


def _instantiate(h):
    return h() if isinstance(h, type) else h


def get_handler(fmt: str, path: str, head: bytes) -> Optional[Handler]:
    for h in _REGISTRY:
        try:
            inst = _instantiate(h)
            if inst.match(fmt, path, head):
                return inst
        except Exception:
            continue
    return None


def all_handlers() -> List[Handler]:
    return [_instantiate(h) for h in _REGISTRY]
