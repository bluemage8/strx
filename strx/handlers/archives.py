"""
handlers/archives.py — 压缩包提串：ZIP / 7-Zip / RAR。

参考 john 的 src/zip2john.c、run/7z2john.pl、src/rar2john.c。

ZIP 是重点：
  - 列出内部文件名（常是口令候选/有用元数据）
  - 检测加密（传统 / WinZip AES / 强加密）
  - 对加密条目解析本地头，产出 john 兼容行：
      WinZip AES  -> $zip2$*0*<strength>*0*<salt>*<val>*<len>*<data>*<auth>*$/zip2$
      传统 PKZIP  -> $pkzip$...（best-effort）
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
from typing import List, Optional

from .base import Handler, HandlerResult, register
from ..generic import extract_all, ExtractOptions

MAX_BLOB_INLINE_SIZE = 16 * 1024 * 1024

# ZIP 内容提串的限制（避免超大档案拖垮/爆内存）
_MAX_ENTRY_BYTES = 8 * 1024 * 1024        # 单条目解压上限
_MAX_TOTAL_BYTES = 64 * 1024 * 1024       # 总解压上限
_MAX_CONTENT_CANDS = 20000                # 内容候选总数上限


def _parse_local_header(data: bytes, off: int) -> Optional[dict]:
    if off + 30 > len(data) or data[off:off + 4] != b"PK\x03\x04":
        return None
    (version, flags, cmptype, mtime, mdate, crc,
     comp_len, uncomp_len, fnamelen, extralen) = struct.unpack(
        "<HHHHHIIIHH", data[off + 4:off + 30])
    name_off = off + 30
    filename = data[name_off:name_off + fnamelen]
    extra_off = name_off + fnamelen
    extra = data[extra_off:extra_off + extralen]
    try:
        fname = filename.decode("utf-8", "replace")
    except Exception:
        fname = repr(filename)
    return {
        "offset": off, "version": version, "flags": flags, "cmptype": cmptype,
        "crc": crc, "comp_len": comp_len, "uncomp_len": uncomp_len,
        "fnamelen": fnamelen, "extralen": extralen, "filename": fname,
        "extra": extra, "data_off": extra_off + extralen,
        "encrypted": bool(flags & 0x1),
        "data_descriptor": bool(flags & 0x8),
        "strong": bool(flags & 0x40),
    }


def _parse_aes_extra(extra: bytes) -> Optional[dict]:
    i = 0
    while i + 4 <= len(extra):
        hid, size = struct.unpack("<HH", extra[i:i + 4])
        body = extra[i + 4:i + 4 + size]
        if hid == 0x9901 and len(body) >= 7:
            ver = struct.unpack("<H", body[0:2])[0]
            strength = body[4]
            actual = struct.unpack("<H", body[5:7])[0]
            return {"version": ver, "strength": strength, "actual_cmptype": actual}
        i += 4 + size
    return None


def _hex(b: bytes) -> str:
    return b.hex()


def _is_text_like(content: bytes) -> bool:
    """判断解压后的内容是否"文本样"，避免对二进制/几何数据提串产生噪声。

    规则：
      - 含 NUL 字节 -> 二进制
      - 能按 UTF-8 解码且可打印字符占比高 -> 文本（兼容中文等多字节）
      - 非 UTF-8 但 ASCII 可打印占比高 -> 文本（Latin-1 等）
      - 否则 -> 二进制
    """
    if not content:
        return False
    sample = content[:16384]
    if b"\x00" in sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        printable = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
        return printable / max(len(sample), 1) > 0.90
    printable = sum(1 for c in text if c.isprintable() or c in "\t\n\r")
    return printable / max(len(text), 1) > 0.85


@register
class ZipHandler(Handler):
    name = "zip"
    formats = ["zip", "docx", "xlsx", "pptx", "apk", "jar", "epub", "war", "ear"]
    category = "archive"

    def extract(self, path, head, data=None) -> HandlerResult:
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                data = b""
        return self._extract(path, data)

    def _extract(self, path, data) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="zip")
        if not data:
            return res
        bname = os.path.basename(path)

        # 1) zipfile 列目录
        entries = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    entries.append({
                        "filename": info.filename,
                        "comp_len": info.compress_size,
                        "uncomp_len": info.file_size,
                        "cmptype": info.compress_type,
                        "encrypted": bool(info.flag_bits & 0x1),
                        "crc": info.CRC,
                    })
        except Exception:
            pass

        res.fields["entry_count"] = len(entries)
        res.fields["entries"] = [e["filename"] for e in entries[:200]]
        enc = [e for e in entries if e["encrypted"]]
        res.fields["encrypted_entries"] = [e["filename"] for e in enc]
        for e in entries:
            self.cand(res, e["filename"], "field", "zip_entry")

        # 2) 解压未加密条目内容并做通用提串（真实 zip 多为 DEFLATE，
        #    原始字节里看不到内容，必须解压才能提到其中的口令/密钥）
        n_content = self._extract_content(res, data, entries)
        if n_content:
            res.fields["content_candidates"] = n_content
            res.notes.append(f"从 {n_content} 条内部条目内容中提取到候选串。")

        if not enc:
            res.notes.append("ZIP 未加密；列出内部文件名作为候选/线索。")
            return res
        res.notes.append(f"ZIP 含 {len(enc)} 个加密条目。")

        # 2) 扫描本地头，挑密文最小的候选（zip2john 策略，最多 8 个）
        candidates = []
        off = 0
        while True:
            off = data.find(b"PK\x03\x04", off)
            if off < 0:
                break
            lh = _parse_local_header(data, off)
            if lh is None:
                off += 4
                continue
            if lh["encrypted"]:
                candidates.append(lh)
            off = lh["data_off"] + 1

        def clen(lh):
            aes = _parse_aes_extra(lh["extra"])
            if aes:
                return max(lh["comp_len"] - (4 + 4 * aes["strength"]) - 12, 0)
            return max(lh["comp_len"] - 12, 0)

        candidates.sort(key=clen)
        for lh in candidates[:8]:
            aes = _parse_aes_extra(lh["extra"])
            line = (self._emit_zip2(bname, path, lh, aes, data) if aes
                    else self._emit_pkzip(bname, path, lh, data))
            if line:
                res.john_lines.append(line)
        return res

    def _extract_content(self, res: HandlerResult, data: bytes, entries: list) -> int:
        """解压未加密条目，对其内容跑通用提串，返回新增候选数。"""
        added = 0
        total = 0
        opt = ExtractOptions(min_len=5, do_hex=False, do_patterns=True,
                             do_keywords=True, do_base64=True)
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if added >= _MAX_CONTENT_CANDS:
                        break
                    if info.flag_bits & 0x1:      # 加密条目跳过
                        continue
                    if info.file_size > _MAX_ENTRY_BYTES:
                        continue
                    if total + info.file_size > _MAX_TOTAL_BYTES:
                        break
                    try:
                        content = z.read(info.filename)   # 自动解压
                    except Exception:
                        continue
                    total += len(content)
                    if not content:
                        continue
                    # 跳过二进制/几何/压缩数据（只对文本样内容提串，避免噪声）
                    if not _is_text_like(content):
                        continue
                    try:
                        for c in extract_all(content, opt):
                            c.detail = (c.detail + "|" if c.detail else "") + info.filename
                            res.candidates.append(c)
                            added += 1
                            if added >= _MAX_CONTENT_CANDS:
                                break
                    except Exception:
                        continue
        except Exception:
            pass
        return added

    def _emit_zip2(self, bname, path, lh, aes, data) -> Optional[str]:
        strength = aes["strength"]
        salt_len = 4 + 4 * strength
        p = lh["data_off"]
        salt = data[p:p + salt_len]
        if len(salt) < salt_len:
            return None
        p += salt_len
        val = data[p:p + 2]
        p += 2
        real_cmpr_len = lh["comp_len"] - 2 - salt_len - 10
        if real_cmpr_len <= 0:
            return None
        auth = data[p + real_cmpr_len:p + real_cmpr_len + 10]
        if real_cmpr_len > MAX_BLOB_INLINE_SIZE:
            data_field = f"ZFILE*{path}*{lh['offset']:x}*{p:x}"
        else:
            data_field = _hex(data[p:p + real_cmpr_len])
        return (f"{bname}/{lh['filename']}:$zip2$*0*{strength:x}*0*"
                f"{_hex(salt)}*{_hex(val)}*{real_cmpr_len:x}*{data_field}*"
                f"{_hex(auth)}*$/zip2$:{lh['filename']}:{bname}:{path}")

    def _emit_pkzip(self, bname, path, lh, data) -> Optional[str]:
        p = lh["data_off"]
        blob = data[p:p + lh["comp_len"]]
        if len(blob) < 12:
            return None
        cs = blob[10:12]
        if lh["data_descriptor"]:
            check = struct.pack(">H", (lh["crc"] >> 16) & 0xFFFF)
        else:
            check = struct.pack(">H", (lh["crc"] >> 16) & 0xFFFF)
        cmptype = lh["cmptype"]
        return (f"{bname}/{lh['filename']}:$pkzip$1*{_hex(check)}*"
                f"1*{cmptype:x}*{min(36, len(blob)):x}*{_hex(cs)}*{_hex(blob)}"
                f"2*0*{lh['comp_len']:x}*{lh['uncomp_len']:x}*{lh['crc']:x}*"
                f"{lh['offset']:x}*0*{cmptype:x}*{lh['comp_len']:x}*{_hex(cs)}*{_hex(blob)}"
                f"$/pkzip$:{lh['filename']}:{bname}::{path}")


@register
class SevenZipHandler(Handler):
    name = "7z"
    formats = ["7z"]
    category = "archive"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="7z")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        res.fields["signature"] = "377ABCAF271C"
        res.notes.append("7-Zip 档案。若加密，建议用 john 自带 7z2john 生成 $7z$ 行"
                         "（头部需 LZMA 解压，本工具仅识别 + 检测 AES coder）。")
        if b"\x06\xF1\x07\x01" in data:
            res.fields["aes_coder"] = True
            res.notes.append("检测到 AES coder（codec 06F10701）——档案很可能加密。")
        return res


@register
class RarHandler(Handler):
    name = "rar"
    formats = ["rar4", "rar5", "rar_old", "rar"]
    category = "archive"

    # RAR5 常量（移植自 john src/rar2john.h）
    RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
    RAR3_MAGIC = b"Rar!\x1a\x07\x00"
    _HEAD_MAIN, _HEAD_FILE, _HEAD_SERVICE, _HEAD_CRYPT, _HEAD_ENDARC = 1, 2, 3, 4, 5
    _HFL_EXTRA, _HFL_DATA = 1, 2
    _SIZE_SALT, _SIZE_INITV, _SIZE_PSWCHECK, _SIZE_PSWCHECK_CSUM = 16, 16, 8, 4
    _LG2_MAX = 24
    _FHEXTRA_CRYPT = 1
    _FHEXTRA_CRYPT_PSWCHECK = 1
    _CHFL_CRYPT_PSWCHECK = 1
    _FHFL_UTIME, _FHFL_CRC32 = 0x02, 0x04

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="rar")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(64 * 1024 * 1024)
            except OSError:
                data = b""
        base = os.path.basename(path)

        off = self._find_magic(data)
        if off is None:
            res.notes.append("疑似 RAR（未找到 Rar! 魔数，可能是 SFX 或损坏）。")
            return res
        if off > 0:
            res.fields["sfx_offset"] = off
            res.notes.append(f"SFX 容器：RAR 魔数位于偏移 {off}。")

        if data[off:off + 8] == self.RAR5_MAGIC:
            res.fields["rar_version"] = 5
            self._parse_rar5(data, off, base, res)
        elif data[off:off + 7] == self.RAR3_MAGIC:
            res.fields["rar_version"] = "3/4"
            self._rar3_hint(data, off, res)
        return res

    @staticmethod
    def _find_magic(data: bytes) -> Optional[int]:
        limit = min(len(data), 4 * 1024 * 1024)
        for magic in (b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00"):
            idx = data.find(magic, 0, limit)
            if idx != -1:
                return idx
        return None

    @staticmethod
    def _vuint(data: bytes, pos: int):
        """RAR5 变长整数（LEB128：每字节低 7 位，最高位为延续位）。"""
        n = 0
        shift = 0
        for _ in range(10):
            if pos >= len(data):
                raise ValueError("vuint 越界")
            c = data[pos]
            pos += 1
            n += (c & 0x7F) << shift
            shift += 7
            if not (c & 0x80):
                return n, pos
        raise ValueError("vuint 溢出")

    def _emit_rar5(self, base, salt, lg2, iv, pswcheck, res):
        # john 格式（hex 编码，见 rar5_common.h 测试向量）：
        # <name>:$rar5$<salt_len>$<salt_hex>$<iter_log2>$<iv_hex>$<pswcheck_len>$<pswcheck_hex>
        line = "%s:$rar5$%d$%s$%d$%s$%d$%s" % (
            base, len(salt), salt.hex(), lg2, iv.hex(),
            len(pswcheck), pswcheck.hex())
        res.john_lines.append(line)
        return line

    def _parse_rar5(self, data: bytes, off: int, base: str, res):
        """移植自 john src/rar2john.c 的 process_file5/read_rar5_header/ProcessExtra50。

        两条产出 $rar5$ 的路径：
          A) 头部加密：HEAD_CRYPT 块给 salt/迭代数，随后首个加密块给 IV；
          B) 文件内容加密：FILE/SERVICE 头 extra 里的 FHEXTRA_CRYPT 块
             （头部明文），直接给 salt/Lg2Count/IV/PswCheck。
        """
        n = len(data)
        pos = off + 8
        salt = None
        lg2 = 0
        pswcheck = b""
        header_encrypted = False
        lines = 0

        while pos + 4 < n:
            cur = pos
            try:
                if header_encrypted:
                    # 头部已加密：本块起始即加密 IV，无法再解析后续块
                    iv = data[pos:pos + self._SIZE_INITV]
                    if len(iv) < self._SIZE_INITV:
                        break
                    if salt is not None:
                        self._emit_rar5(base, salt, lg2, iv, pswcheck, res)
                        lines += 1
                    break
                pos += 4                                   # head_crc
                bs_start = pos
                block_size, pos = self._vuint(data, pos)
                head_size = block_size + 4 + (pos - bs_start)
                header_type = data[pos]
                pos += 1
                flags, pos = self._vuint(data, pos)
                extra_size = 0
                if flags & self._HFL_EXTRA:
                    extra_size, pos = self._vuint(data, pos)
                data_size = 0
                if flags & self._HFL_DATA:
                    data_size, pos = self._vuint(data, pos)
            except Exception:
                break

            if header_type == self._HEAD_CRYPT:
                try:
                    _ver, pos = self._vuint(data, pos)
                    enc_flags, pos = self._vuint(data, pos)
                    use_psw = bool(enc_flags & self._CHFL_CRYPT_PSWCHECK)
                    lg2 = data[pos]
                    pos += 1
                    if lg2 > self._LG2_MAX:
                        res.notes.append("RAR5 lg2count 异常（疑似文件损坏）。")
                    salt = data[pos:pos + self._SIZE_SALT]
                    pos += self._SIZE_SALT
                    if use_psw:
                        pswcheck = data[pos:pos + self._SIZE_PSWCHECK]
                        pos += self._SIZE_PSWCHECK
                        pos += self._SIZE_PSWCHECK_CSUM    # 校验和（不验证）
                    header_encrypted = True
                    res.fields["header_encrypted"] = True
                    res.notes.append("RAR5 头部加密(-hp)：salt/迭代数取自 HEAD_CRYPT，IV 取自下一加密块。")
                except Exception:
                    break

            elif header_type in (self._HEAD_FILE, self._HEAD_SERVICE):
                try:
                    file_flags, pos = self._vuint(data, pos)
                    _unp, pos = self._vuint(data, pos)
                    _attr, pos = self._vuint(data, pos)
                    if file_flags & self._FHFL_UTIME:
                        pos += 4
                    if file_flags & self._FHFL_CRC32:
                        pos += 4
                    _comp, pos = self._vuint(data, pos)
                    _host, pos = self._vuint(data, pos)
                    name_size, pos = self._vuint(data, pos)
                    name = data[pos:pos + name_size]
                    pos += name_size
                    nm = name.decode("utf-8", "ignore").strip("\x00")
                    if nm:
                        self.cand(res, nm, "field", "rar_entry")
                    # 扫描 extra 区找 FHEXTRA_CRYPT（ProcessExtra50）
                    extra_end = pos + extra_size
                    while pos < extra_end:
                        fsize, pos = self._vuint(data, pos)
                        ftype, pos = self._vuint(data, pos)
                        body = data[pos:pos + fsize]
                        pos += fsize
                        if ftype == self._FHEXTRA_CRYPT and len(body) >= 43:
                            bp = 0
                            _ever, bp = self._vuint(body, bp)
                            cflags, bp = self._vuint(body, bp)
                            if cflags & self._FHEXTRA_CRYPT_PSWCHECK:
                                c_lg2 = body[bp]; bp += 1
                                c_salt = body[bp:bp + self._SIZE_SALT]; bp += self._SIZE_SALT
                                c_iv = body[bp:bp + self._SIZE_INITV]; bp += self._SIZE_INITV
                                c_psw = body[bp:bp + self._SIZE_PSWCHECK]
                                if len(c_salt) == self._SIZE_SALT and len(c_iv) == self._SIZE_INITV:
                                    self._emit_rar5(base, c_salt, c_lg2, c_iv, c_psw, res)
                                    lines += 1
                                    res.fields.setdefault("encrypted_entries", []).append(nm or "?")
                            break  # 与 rar2john 一致：找到 CRYPT 即停止本块 extra
                except Exception:
                    pass

            elif header_type == self._HEAD_ENDARC:
                break

            pos = cur + head_size + data_size
            if pos <= cur:
                break

        if lines == 0 and not header_encrypted:
            res.notes.append("RAR5 档案未发现加密参数（未设口令或仅元数据加密）。")
        elif lines:
            res.notes.append(f"RAR5 文件内容加密：已生成 {lines} 条 $rar5$ 行（AES-256，PBKDF2-SHA256）。")

    def _rar3_hint(self, data: bytes, off: int, res):
        """RAR3/4：$RAR3$ 格式多变体且无样本可验证，仅识别 + 提示。"""
        try:
            flags = struct.unpack("<H", data[off + 0x13:off + 0x15])[0]
            if flags & 0x0080:
                res.fields["header_encrypted"] = True
                res.notes.append("RAR3/4 头部加密(-hp)。salt 在 EOF-24 处前 8 字节；"
                                 "建议用 rar2john 生成 $RAR3$ 行。")
            else:
                res.notes.append("RAR3/4。建议用 rar2john 生成 $RAR3$ 行。")
        except Exception:
            res.notes.append("RAR3/4。建议用 rar2john 生成 $RAR3$ 行。")

