"""
handlers/documents.py — 文档提串：PDF / MS Office / ODF。

参考 john 的 run/pdf2john.py、run/office2john.py、run/libreoffice2john.py。

PDF : 解析 /Encrypt 字典，产出 $pdf$ 行（best-effort，复杂对象建议用 pdf2john）。
Office(OLE2): 检测加密流(EncryptionInfo)，提取 Agile/CryptoAPI 参数与摘要元数据。
ODF : zip 内 META-INF/manifest.xml 的加密属性。

依赖说明：Office/ODF 的结构化解析尽量用标准库；若装有 olefile 则更深。
所有 handler 都"尽力而为"，解析失败时回退到识别 + 通用提串。
"""

from __future__ import annotations

import os
import re
import zipfile
from typing import Optional

from .base import Handler, HandlerResult, register


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def _pdf_find_encrypt_obj(data: bytes) -> Optional[bytes]:
    """定位 /Encrypt 字典对象体（best-effort）。"""
    # 先找 trailer 里 /Encrypt N R 的引用
    m = re.search(rb"/Encrypt\s+(\d+)\s+(\d+)\s+R", data)
    if m:
        objnum = m.group(1)
        # 找 "N G obj ... endobj"
        om = re.search(rb"(?<![0-9])" + re.escape(objnum) + rb"\s+\d+\s+obj(.*?)endobj",
                       data, re.S)
        if om:
            return om.group(1)
    # 直接找含 /Filter /Standard 的 Encrypt 字典
    om = re.search(rb"<<.*?/Filter\s*/Standard.*?>>", data, re.S)
    if om:
        return om.group(0)
    return None


def _pdf_get_int(body: bytes, key: bytes, default=None):
    m = re.search(re.escape(key) + rb"\s+(-?\d+)", body)
    return int(m.group(1)) if m else default


def _pdf_get_string(body: bytes, key: bytes) -> Optional[bytes]:
    """提取 /Key 后面的字符串（字面量 (...) 或十六进制 <...>）。"""
    m = re.search(re.escape(key) + rb"\s*(\(|<)", body)
    if not m:
        return None
    start = m.end() - 1
    if body[start:start + 1] == b"<":
        end = body.find(b">", start)
        if end < 0:
            return None
        hx = re.sub(rb"[^0-9A-Fa-f]", b"", body[start + 1:end])
        try:
            return bytes.fromhex(hx.decode()) if len(hx) % 2 == 0 else bytes.fromhex(hx.decode() + "0")
        except Exception:
            return None
    # 字面量：处理括号配对与转义
    depth = 0
    i = start
    out = bytearray()
    while i < len(body):
        c = body[i:i + 1]
        if c == b"\\" and i + 1 < len(body):
            nxt = body[i + 1:i + 2]
            mapping = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b",
                       b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\"}
            if nxt in mapping:
                out += mapping[nxt]
                i += 2
                continue
            if nxt.isdigit():
                oct = body[i + 1:i + 4]
                oct = re.sub(rb"[^0-7]", b"", oct)[:3]
                out.append(int(oct, 8) & 0xFF)
                i += 4
                continue
            i += 2
            continue
        if c == b"(":
            depth += 1
            if depth > 1:
                out += c
        elif c == b")":
            depth -= 1
            if depth == 0:
                break
            out += c
        else:
            out += c
        i += 1
    return bytes(out)


@register
class PdfHandler(Handler):
    name = "pdf"
    formats = ["pdf"]
    category = "document"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="pdf")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(16 * 1024 * 1024)
            except OSError:
                data = b""
        # PDF 版本
        m = re.match(rb"%PDF-(\d\.\d)", data)
        if m:
            res.fields["pdf_version"] = m.group(1).decode()
        body = _pdf_find_encrypt_obj(data)
        if body is None:
            res.notes.append("PDF 未加密（或未找到 /Encrypt）。")
            return res

        V = _pdf_get_int(body, b"/V", 1)
        R = _pdf_get_int(body, b"/R", 2)
        Length = _pdf_get_int(body, b"/Length", 40)
        P = _pdf_get_int(body, b"/P", -1)
        EncMeta = _pdf_get_int(body, b"/EncryptMetadata", 1)
        res.fields.update({"V": V, "R": R, "Length": Length, "P": P,
                           "EncryptMetadata": EncMeta})

        # /ID（trailer）
        idm = re.search(rb"/ID\s*\[\s*<([0-9A-Fa-f]*)>", data)
        id_hex = idm.group(1).decode() if idm else ""
        id_bytes = bytes.fromhex(id_hex) if id_hex else b""

        O = _pdf_get_string(body, b"/O") or b""
        U = _pdf_get_string(body, b"/U") or b""
        OE = _pdf_get_string(body, b"/OE")
        UE = _pdf_get_string(body, b"/UE")

        # 按 revision 截断到 max_key_length
        max_key = 32 if R <= 4 else 48
        O = O[:max_key]
        U = U[:max_key]
        if OE:
            OE = OE[:32]
        if UE:
            UE = UE[:32]

        res.fields["has_O"] = bool(O)
        res.fields["has_U"] = bool(U)

        if not O or not U:
            res.notes.append("PDF 加密但 /O 或 /U 提取失败（对象结构复杂）。"
                             "建议用 john 自带 pdf2john 生成 $pdf$ 行。")
            return res

        # 组装 $pdf$V*R*Length*P*EncMeta*idlen*id*ulen*u*olen*o[*uel*ue*oel*oe]
        parts = [f"$pdf${V}*{R}*{Length}*{P}*{EncMeta}",
                 f"{len(id_bytes)}*{id_hex}",
                 f"{len(U)}*{U.hex()}",
                 f"{len(O)}*{O.hex()}"]
        if R >= 5:
            if UE:
                parts.append(f"{len(UE)}*{UE.hex()}")
            if OE:
                parts.append(f"{len(OE)}*{OE.hex()}")
        line = "*".join(parts)
        res.john_lines.append(f"{os.path.basename(path)}:{line}")
        res.notes.append("已从 /Encrypt 字典生成 $pdf$ 行（best-effort；"
                         "若爆破失败请用 pdf2john 核对）。")
        return res


# ---------------------------------------------------------------------------
# MS Office (OLE2)
# ---------------------------------------------------------------------------

@register
class OfficeHandler(Handler):
    name = "office"
    formats = ["ole2", "office", "oldoffice", "onenote", "accdb"]
    category = "document"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="ole2")
        res.fields["container"] = "OLE2/CFB"
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(16 * 1024 * 1024)
            except OSError:
                data = b""

        # 尝试用 olefile 深入解析
        try:
            import olefile
            if olefile.isOleFile(path):
                ole = olefile.OleFileIO(path)
                streams = ole.listdir()
                res.fields["streams"] = ["/".join(s) for s in streams[:50]]
                names = {"/".join(s) for s in streams}
                if "EncryptionInfo" in names:
                    res.fields["encrypted"] = True
                    ei = ole.openstream("EncryptionInfo").read()
                    self._parse_encryption_info(ei, os.path.basename(path), res)
                elif "WordDocument" in names or "Workbook" in names or "Book" in names or \
                        "PowerPoint Document" in names:
                    res.fields["encrypted"] = False
                    res.notes.append("旧版 Office(97-2003) 文档。若设口令，"
                                     "建议用 office2john 生成 $oldoffice$ 行。")
                # 提取摘要元数据（作者/标题等）作为候选
                for s in streams:
                    sn = "/".join(s)
                    if "SummaryInformation" in sn or "DocumentSummaryInformation" in sn:
                        try:
                            raw = ole.openstream(s).read()
                            for c in self._extract_ole_strings(raw):
                                self.cand(res, c, "field", "office_meta")
                        except Exception:
                            pass
                ole.close()
            else:
                res.notes.append("非标准 OLE2。")
        except ImportError:
            res.notes.append("未安装 olefile，仅做 OLE2 识别。"
                             " pip install olefile 可启用深度解析。")
            # 退化：从原始数据抓 UTF-16 字符串（元数据常是 UTF-16）
            for c in self._extract_utf16_strings(data[:65536]):
                self.cand(res, c, "field", "ole2_str")
        except Exception as e:
            res.notes.append(f"OLE2 解析异常: {e}")
        return res

    # -- EncryptionInfo 解析（移植自 john run/office2john.py）---------------

    def _parse_encryption_info(self, ei: bytes, base: str, res):
        """解析 EncryptionInfo 流，按 office2john 逻辑生成 $office$ 行。

        头 8 字节：VerMajor(2) VerMinor(2) Flags(4)，均小端。
          (4,4)+fAgile(0x40) → Agile(2010/2013)，其余为 XML；
          其它版本 → Office 2007 CryptoAPI 头。
        """
        import struct
        if len(ei) < 8:
            res.notes.append("EncryptionInfo 过短，无法解析。")
            return
        major = struct.unpack("<H", ei[0:2])[0]
        minor = struct.unpack("<H", ei[2:4])[0]
        flags = struct.unpack("<I", ei[4:8])[0]
        res.fields["enc_major"] = major
        res.fields["enc_minor"] = minor
        res.fields["enc_flags"] = f"0x{flags:x}"

        if flags == 16:  # fExternal
            res.notes.append("外部加密 provider（fExternal），office2john 不支持。")
            return

        if major == 4 and minor == 4:
            res.fields["agile"] = True
            if flags != 0x40:
                res.notes.append("版本 4.4 但 flags 非 fAgile，仍尝试 XML 解析。")
            self._parse_agile(ei[8:], base, res)
        else:
            res.fields["cryptoapi2007"] = True
            self._parse_cryptoapi(ei, base, res)

    def _parse_cryptoapi(self, ei: bytes, base: str, res):
        """Office 2007 CryptoAPI 加密头 → $office$*2007*... 行。"""
        import struct, binascii
        try:
            off = 8
            def u32():
                nonlocal off
                v = struct.unpack("<I", ei[off:off + 4])[0]
                off += 4
                return v
            header_length = u32()          # DWORD@8
            u32()                          # skipFlags
            u32()                          # sizeExtra
            alg_id = u32()                 # algId
            alg_hash_id = u32()            # algHashId
            key_size = u32()               # keySize
            u32()                          # providerType
            u32()                          # unused
            u32()                          # unused
            # headerLength 已对后 8 个字段各 -4，共 -32
            csp_len = header_length - 32
            if csp_len < 0 or off + csp_len > len(ei):
                res.notes.append("CryptoAPI 头解析失败（CSP 长度越界）。")
                return
            csp_raw = ei[off:off + csp_len]
            off += csp_len
            try:
                provider = csp_raw.decode("utf-16-le").rstrip("\x00").lower()
            except Exception:
                provider = ""
            res.fields["csp"] = provider
            res.fields["key_size"] = key_size
            res.fields["alg_id"] = f"0x{alg_id:04x}"
            res.fields["alg_hash_id"] = f"0x{alg_hash_id:04x}"

            salt_size = u32()
            if salt_size != 16 or off + salt_size + 16 + 4 > len(ei):
                res.notes.append("CryptoAPI salt/verifier 解析失败。")
                return
            salt = ei[off:off + salt_size]; off += salt_size
            enc_verifier = ei[off:off + 16]; off += 16
            verifier_hash_size = u32()
            if verifier_hash_size <= 0 or off + verifier_hash_size > len(ei):
                verifier_hash_size = max(0, len(ei) - off)
            enc_verifier_hash = ei[off:off + verifier_hash_size]

            line = "%s:$office$*%d*%d*%d*%d*%s*%s*%s" % (
                base, 2007, verifier_hash_size, key_size, salt_size,
                binascii.hexlify(salt).decode("ascii"),
                binascii.hexlify(enc_verifier).decode("ascii"),
                binascii.hexlify(enc_verifier_hash)[:64].decode("ascii"))
            res.john_lines.append(line)
            res.notes.append(f"Office 2007 CryptoAPI 加密"
                             f"（CSP={provider or '?'}, keySize={key_size}）。已生成 $office$ 行。")
        except Exception as e:
            res.notes.append(f"CryptoAPI 解析异常: {e}")

    def _parse_agile(self, data: bytes, base: str, res):
        """Agile 加密(2010/2013/365)：data 为偏移 8 之后的 XML → $office$*2010/2013*... 行。"""
        import binascii, base64 as b64
        try:
            from xml.etree import ElementTree
            xml = data
            if b"<?xml" in xml:
                xml = xml[xml.find(b"<?xml"):]
            end_tag = b"</encryption>"
            if end_tag in xml:
                xml = xml[:xml.find(end_tag) + len(end_tag)]
            root = ElementTree.fromstring(xml)
            ns = "{http://schemas.microsoft.com/office/2006/keyEncryptor/password}"
            for node in root.iter(ns + "encryptedKey"):
                a = node.attrib
                spin = int(a["spinCount"])
                salt_size = int(a["saltSize"])
                key_bits = int(a["keyBits"])
                hash_alg = a.get("hashAlgorithm", "")
                version = 2010 if hash_alg == "SHA1" else (2013 if hash_alg == "SHA512" else 0)
                salt_hex = binascii.hexlify(b64.decodebytes(a["saltValue"].encode())).decode("ascii")
                evhi = binascii.hexlify(
                    b64.decodebytes(a["encryptedVerifierHashInput"].encode())).decode("ascii")
                evhv = binascii.hexlify(
                    b64.decodebytes(a["encryptedVerifierHashValue"].encode())).decode("ascii")
                res.fields.update({"spin_count": spin, "key_bits": key_bits,
                                   "salt_size": salt_size, "hash_algorithm": hash_alg,
                                   "cipher": a.get("cipherAlgorithm", "")})
                if version:
                    line = "%s:$office$*%d*%d*%d*%d*%s*%s*%s" % (
                        base, version, spin, key_bits, salt_size,
                        salt_hex, evhi, evhv[:64])
                    res.john_lines.append(line)
                    res.notes.append(f"Agile 加密（Office {version}，{hash_alg}）。已生成 $office$ 行。")
                else:
                    res.notes.append(f"Agile 加密，但 hash 算法 {hash_alg} 不受支持。")
                return
            res.notes.append("Agile XML 中未找到 encryptedKey 节点。")
        except Exception as e:
            res.notes.append(f"Agile XML 解析异常: {e}")

    @staticmethod
    def _extract_ole_strings(raw: bytes):
        out = []
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw):
            try:
                s = m.group(0).decode("utf-16-le")
            except Exception:
                continue
            s = s.strip()
            if s and not s.startswith("\\x00"):
                out.append(s)
        return out

    @staticmethod
    def _extract_utf16_strings(raw: bytes):
        out = []
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw):
            try:
                out.append(m.group(0).decode("utf-16-le").strip())
            except Exception:
                pass
        return out


# ---------------------------------------------------------------------------
# ODF (OpenDocument)
# ---------------------------------------------------------------------------

@register
class OdfHandler(Handler):
    name = "odf"
    formats = ["odf", "opendocument"]
    category = "document"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="odf")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(8 * 1024 * 1024)
            except OSError:
                data = b""
        try:
            import io
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "META-INF/manifest.xml" in names:
                    man = z.read("META-INF/manifest.xml").decode("utf-8", "ignore")
                    # 找加密属性
                    attrs = {}
                    for key in ("algorithm-name", "iteration-count", "key-size",
                                "salt", "initialisation-vector", "checksum",
                                "checksum-type", "start-key-generation-name"):
                        m = re.search(re.escape(key) + r'="([^"]+)"', man)
                        if m:
                            attrs[key] = m.group(1)
                    if attrs:
                        res.fields["odf_encryption"] = attrs
                        res.notes.append("ODF 文档含加密属性（algorithm/iteration/salt/iv）。"
                                         "建议用 libreoffice2john 生成 $odf$ 行。")
                    else:
                        res.notes.append("ODF 文档（未加密或未发现加密属性）。")
                    # meta.xml 元数据
                    if "meta.xml" in names:
                        meta = z.read("meta.xml").decode("utf-8", "ignore")
                        for tag in ("dc:title", "dc:subject", "dc:description",
                                    "meta:keyword", "dc:creator"):
                            m = re.search(re.escape(tag) + r'>([^<]+)<', meta)
                            if m:
                                self.cand(res, m.group(1).strip(), "field", f"odf_{tag}")
        except Exception as e:
            res.notes.append(f"ODF 解析异常: {e}")
        return res
