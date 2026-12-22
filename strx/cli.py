"""
cli.py — strx 统一提串工具的命令行入口。

用法示例：
    python -m strx file.bin                     # 报告模式：识别 + 提串摘要
    python -m strx --wordlist file.bin          # 只输出候选串（可管道给 john）
    python -m strx --john file.zip              # 输出 john 兼容 hash 行
    python -m strx --json file.docx             # 结构化 JSON
    python -m strx --min-len 6 --min-entropy 2.5 file
    python -m strx file1 file2 dir/             # 多文件 / 目录递归
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .detect import detect, Detection
from .generic import ExtractOptions, extract_all, Candidate
from . import johnfmt
from .handlers import get_handler, all_handlers  # 触发 handler 注册
from .handlers import base as hbase

# 导入各 handler 模块以完成注册
from . import handlers  # noqa: F401


def _load_handlers():
    """导入各 handler 子模块以完成注册。"""
    import importlib
    for mod in ("text", "keys", "archives", "documents", "databases",
                "credentials", "disk"):
        try:
            importlib.import_module(f"strx.handlers.{mod}")
        except Exception as e:  # pragma: no cover
            print(f"[warn] handler 模块 {mod} 加载失败: {e}", file=sys.stderr)


_load_handlers()


# ---------------------------------------------------------------------------
# 参数
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="strx",
        description="统一文件提串工具：识别格式并从任意文件提取候选字符串 / john 兼容 hash。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("targets", nargs="*", help="文件或目录（目录会递归处理）")
    p.add_argument("-r", "--recursive", action="store_true", help="目录递归（默认开启）")

    out = p.add_argument_group("输出")
    out.add_argument("--report", action="store_true", help="人类可读报告（默认）")
    out.add_argument("--wordlist", "-w", action="store_true",
                     help="仅输出候选字符串（每行一个，可管道给 john --wordlist=...）")
    out.add_argument("--john", "-j", action="store_true",
                     help="输出 john 兼容 hash 行（来自格式 handler 与 hash 识别）")
    out.add_argument("--json", action="store_true", help="结构化 JSON 输出")
    out.add_argument("--fields", action="store_true", help="打印格式 handler 提取的结构化字段")
    out.add_argument("-o", "--output", help="写入文件而非 stdout")

    flt = p.add_argument_group("过滤")
    flt.add_argument("--min-len", type=int, default=4, help="候选串最小长度（默认4）")
    flt.add_argument("--max-len", type=int, default=4096, help="候选串最大长度（默认4096）")
    flt.add_argument("--min-entropy", type=float, default=0.0, help="最小香农熵")
    flt.add_argument("--max-entropy", type=float, default=8.0, help="最大香农熵")
    flt.add_argument("--charset", help="要求包含的字符集类别（l小写 L大写 d数字 s符号），如 'd' 表示须含数字")
    flt.add_argument("--source", help="仅保留指定来源（ascii/utf16le/utf16be/utf8/base64/hex/pattern/keyword）")
    flt.add_argument("--no-utf16", action="store_true", help="禁用 UTF-16 提取")
    flt.add_argument("--no-utf8", action="store_true", help="禁用 UTF-8 提取")
    flt.add_argument("--no-base64", action="store_true", help="禁用 Base64 提取")
    flt.add_argument("--no-hex", action="store_true", help="禁用 Hex 提取")
    flt.add_argument("--no-patterns", action="store_true", help="禁用结构化模式（邮箱/URL等）")
    flt.add_argument("--no-keywords", action="store_true", help="禁用关键字上下文提取")
    flt.add_argument("--no-dedup", action="store_true", help="不去重")
    flt.add_argument("--limit", type=int, default=0, help="最多输出多少条候选（0=不限）")
    flt.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024,
                     help="单文件最多读取字节数（默认64MiB）")

    det = p.add_argument_group("识别")
    det.add_argument("--format", help="强制指定格式（跳过自动识别），如 zip/pdf/ole2")
    det.add_argument("--list-formats", action="store_true", help="列出内置 handler 与已知格式后退出")

    p.add_argument("--version", action="version", version=f"strx {__version__}")
    return p


# ---------------------------------------------------------------------------
# 收集目标文件
# ---------------------------------------------------------------------------

def collect_targets(targets: List[str], recursive: bool = True) -> List[str]:
    files: List[str] = []
    for t in targets:
        if os.path.isdir(t):
            if recursive:
                for root, _, names in os.walk(t):
                    for nm in names:
                        files.append(os.path.join(root, nm))
            else:
                for nm in os.listdir(t):
                    fp = os.path.join(t, nm)
                    if os.path.isfile(fp):
                        files.append(fp)
        elif os.path.isfile(t):
            files.append(t)
        else:
            print(f"[warn] 跳过不存在的路径: {t}", file=sys.stderr)
    return files


# ---------------------------------------------------------------------------
# 单文件处理
# ---------------------------------------------------------------------------

def make_options(args) -> ExtractOptions:
    return ExtractOptions(
        min_len=args.min_len, max_len=args.max_len,
        do_utf16le=not args.no_utf16, do_utf16be=not args.no_utf16,
        do_utf8=not args.no_utf8, do_base64=not args.no_base64,
        do_hex=not args.no_hex, do_patterns=not args.no_patterns,
        do_keywords=not args.no_keywords,
        min_entropy=args.min_entropy, max_entropy=args.max_entropy,
        require_charset=args.charset, dedup=not args.no_dedup,
    )


def process_file(path: str, args, opt: ExtractOptions) -> dict:
    result = {
        "file": path,
        "size": os.path.getsize(path) if os.path.exists(path) else 0,
        "detections": [],
        "handler": None,
        "handler_fields": {},
        "john_lines": [],
        "candidates": [],
        "hash_guesses": [],
        "notes": [],
        "error": None,
    }

    # 读取文件（限长）
    try:
        with open(path, "rb") as f:
            data = f.read(args.max_bytes)
    except OSError as e:
        result["error"] = str(e)
        return result

    head = data[:4096]

    # 1) 格式识别
    forced = args.format
    if forced:
        dets = [Detection(format=forced, category="forced", confidence=1.0,
                          evidence="forced via --format")]
    else:
        dets = detect(path)
    result["detections"] = [
        {"format": d.format, "category": d.category,
         "confidence": round(d.confidence, 2), "evidence": d.evidence}
        for d in dets
    ]

    # 2) 通用提串
    cands = extract_all(data, opt)
    if args.source:
        cands = [c for c in cands if c.source == args.source]
    if args.limit:
        cands = cands[:args.limit]
    result["candidates"] = [c.to_dict() for c in cands]

    # 3) 格式专属 handler
    fmt = dets[0].format if dets else "unknown"
    handler = get_handler(fmt, path, head) if dets else None
    if handler is None and dets:
        # 尝试用次优识别
        for d in dets[1:4]:
            handler = get_handler(d.format, path, head)
            if handler:
                break
    if handler:
        try:
            hres = handler.extract(path, head, data)
            hres.handler = handler.name
            hres.format = fmt
            result["handler"] = handler.name
            result["handler_fields"] = {k: _jsonable(v) for k, v in hres.fields.items()}
            result["john_lines"].extend(hres.john_lines)
            result["notes"].extend(hres.notes)
            # handler 产出的候选并入
            for c in hres.candidates:
                if not args.limit or len(result["candidates"]) < args.limit:
                    result["candidates"].append(c.to_dict())
        except Exception as e:
            result["notes"].append(f"[handler error] {handler.name}: {e}")

    # 4) 从候选里识别疑似 hash（供 --john / --fields）
    #    廉价预筛：只有"hash 长度的纯 hex"或"$/{ 开头"才进入多正则识别，
    #    避免对百万级普通候选逐个跑 is_probably_hash。
    seen_hash = set()
    for c in cands:
        v = c.value
        if not (c.looks_like_hash() or v[:1] in ("$", "{")):
            continue
        if c.looks_like_hash() or johnfmt.is_probably_hash(v):
            for g in johnfmt.identify_hash(v):
                key = (v, g.john_format)
                if key in seen_hash:
                    continue
                seen_hash.add(key)
                result["hash_guesses"].append({
                    "value": v, "source": c.source,
                    "john_format": g.john_format,
                    "hashcat_mode": g.hashcat_mode, "note": g.note,
                })
            if len(result["hash_guesses"]) > 200:
                break

    # 5) 若请求 --john 且没有 handler 行，用识别出的 hash 生成裸行
    if args.john and not result["john_lines"]:
        for hg in result["hash_guesses"][:100]:
            result["john_lines"].append(hg["value"])

    return result


def _jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    return v


# ---------------------------------------------------------------------------
# 输出渲染
# ---------------------------------------------------------------------------

def render_report(path: str, r: dict) -> str:
    lines = []
    lines.append("=" * 72)
    lines.append(f"文件: {r['file']}  ({r['size']} bytes)")
    if r["error"]:
        lines.append(f"  [错误] {r['error']}")
        return "\n".join(lines)

    lines.append("格式识别:")
    if r["detections"]:
        for d in r["detections"][:5]:
            lines.append(f"  - {d['format']}  [{d['category']}]  conf={d['confidence']}  ({d['evidence']})")
    else:
        lines.append("  - (未识别，按通用模式处理)")

    if r["handler"]:
        lines.append(f"专属处理器: {r['handler']}")
    if r["notes"]:
        for n in r["notes"]:
            lines.append(f"  注: {n}")

    if r["handler_fields"]:
        lines.append("结构化字段:")
        for k, v in r["handler_fields"].items():
            sv = str(v)
            if len(sv) > 120:
                sv = sv[:117] + "..."
            lines.append(f"  {k}: {sv}")

    if r["john_lines"]:
        lines.append(f"John 兼容行 ({len(r['john_lines'])}):")
        for jl in r["john_lines"][:20]:
            lines.append(f"  {jl}")
        if len(r["john_lines"]) > 20:
            lines.append(f"  ... 还有 {len(r['john_lines'])-20} 行")

    if r["hash_guesses"]:
        lines.append(f"疑似 hash ({len(r['hash_guesses'])}):")
        for hg in r["hash_guesses"][:15]:
            _m = hg["hashcat_mode"]
            _ms = str(_m) if _m is not None else "文件型/无"
            lines.append(f"  {hg['value'][:48]}  -> {hg['john_format']} (hashcat {_ms}) {hg['note']}")

    cands = r["candidates"]
    lines.append(f"候选字符串: {len(cands)} 条")
    # 按来源统计
    by_src = {}
    for c in cands:
        by_src[c["source"]] = by_src.get(c["source"], 0) + 1
    if by_src:
        lines.append("  来源分布: " + ", ".join(f"{k}={v}" for k, v in sorted(by_src.items())))
    # 展示前若干条
    show = cands[:30]
    for c in show:
        v = c["value"]
        if len(v) > 100:
            v = v[:97] + "..."
        lines.append(f"  [{c['source']:<8}] len={c['length']:<4} H={c['entropy']:.2f} cs={c['charset']:<5} {v}")
    if len(cands) > len(show):
        lines.append(f"  ... 还有 {len(cands)-len(show)} 条（用 --wordlist 导出全部）")
    return "\n".join(lines)


def render_wordlist(r: dict) -> str:
    return "\n".join(c["value"] for c in r["candidates"])


def render_john(r: dict) -> str:
    return "\n".join(r["john_lines"])


def render_fields(r: dict) -> str:
    lines = [f"# {r['file']}"]
    if r["detections"]:
        lines.append("# 识别: " + ", ".join(d["format"] for d in r["detections"][:3]))
    if r["handler"]:
        lines.append(f"# handler: {r['handler']}")
    for k, v in r["handler_fields"].items():
        sv = str(v)
        if len(sv) > 200:
            sv = sv[:197] + "..."
        lines.append(f"{k}: {sv}")
    for n in r["notes"]:
        lines.append(f"# 注: {n}")
    return "\n".join(lines) if len(lines) > 1 else ""


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_formats:
        print("内置 handler:")
        for h in all_handlers():
            print(f"  {h.name:<20} formats={h.formats} category={h.category}")
        print("\n已知格式签名:")
        from .signatures import all_signature_names
        print("  " + ", ".join(all_signature_names()))
        return 0

    if not args.targets:
        build_parser().print_help()
        return 1

    files = collect_targets(args.targets, recursive=args.recursive)
    if not files:
        print("[warn] 没有找到要处理的文件", file=sys.stderr)
        return 1

    opt = make_options(args)

    # 决定输出模式
    mode = "report"
    if args.wordlist:
        mode = "wordlist"
    elif args.john:
        mode = "john"
    elif args.json:
        mode = "json"
    elif args.fields:
        mode = "fields"

    out_chunks: List[str] = []
    all_results = []
    for fp in files:
        r = process_file(fp, args, opt)
        all_results.append(r)
        if mode == "report":
            out_chunks.append(render_report(fp, r))
        elif mode == "wordlist":
            wl = render_wordlist(r)
            if wl:
                out_chunks.append(wl)
        elif mode == "john":
            jl = render_john(r)
            if jl:
                out_chunks.append(jl)
        elif mode == "fields":
            fl = render_fields(r)
            if fl:
                out_chunks.append(fl)
        elif mode == "json":
            pass  # 统一在最后 dump

    if mode == "json":
        payload = all_results if len(all_results) > 1 else all_results[0]
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    else:
        sep = "\n" if mode != "report" else "\n"
        text = sep.join(out_chunks)

    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace") as f:
            f.write(text)
        print(f"[ok] 已写入 {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
