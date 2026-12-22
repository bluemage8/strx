"""
handlers/keys.py — 私钥/密钥文件提串。

覆盖：
  - PEM (RSA/EC/OPENSSH/PRIVATE KEY/ENCRYPTED)
  - OpenSSH 私钥
  - PuTTY .ppk
  - GPG/PGP (二进制或 ASCII-armored)
  - PKCS#12 (.p12/.pfx) —— 检测 + 提示

对"提串"而言，重点是：
  - 判断私钥是否带口令保护（DEK-Info / Proc-Type headers）
  - 提取可作候选的元数据（comment、cipher、迭代次数）
  - 若是加密 PEM，提示用 john 的相应格式
"""

from __future__ import annotations

import re
from .base import Handler, HandlerResult, register

_PEM_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]+?)-----")
_PEM_PROCT = re.compile(rb"Proc-Type:\s*4,ENCRYPTED")
_PEM_DEKINFO = re.compile(rb"DEK-Info:\s*([A-Za-z0-9\-]+)\s*,\s*([0-9A-Fa-f,]+)")
_SSH_COMMENT = re.compile(rb"comment:\s*(.+)")


def _scan_pem(data: bytes):
    """返回 (种类列表, 是否加密, 加密算法, salt/iv hex)。"""
    kinds = []
    encrypted = False
    cipher = ""
    salt_iv = ""
    for m in _PEM_BEGIN.finditer(data):
        kinds.append(m.group(1).decode("ascii", "ignore"))
    if _PEM_PROCT.search(data):
        encrypted = True
    dm = _PEM_DEKINFO.search(data)
    if dm:
        encrypted = True
        cipher = dm.group(1).decode("ascii", "ignore")
        salt_iv = dm.group(2).decode("ascii", "ignore").replace(",", "")
    return kinds, encrypted, cipher, salt_iv


@register
class PemHandler(Handler):
    name = "pem"
    formats = ["pem_private", "pem_encrypted", "pem_rsa", "pem_dsa", "pem_ec",
               "pem_public", "pem_cert", "ssh2_key", "ssh2_enc",
               "pem", "rsa_private", "ec_private", "ssh_agent"]
    # 注意：openssh_key 交给专门的 OpenSSHHandler（有 openssh-key-v1 解析）
    category = "key"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="pem")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        kinds, encrypted, cipher, salt_iv = _scan_pem(data)
        res.fields["pem_kinds"] = kinds
        res.fields["encrypted"] = encrypted
        if encrypted:
            res.fields["cipher"] = cipher
            res.fields["salt_iv_hex"] = salt_iv
            res.notes.append(f"PEM 私钥已加密（{cipher}）。可用 john --format=pem 爆破。")
            # PEM 加密行的 john 格式较特殊，这里给出提示而非具体行
        # 提取注释/标签作为候选
        for m in re.finditer(rb"Comment:\s*(.+)", data):
            self.cand(res, m.group(1).decode("utf-8", "ignore"), "field", "pem_comment")
        for m in re.finditer(rb"-----BEGIN ([A-Z0-9 ]+?)-----", data):
            self.cand(res, m.group(1).decode("ascii", "ignore"), "field", "pem_kind")
        return res


@register
class OpenSSHHandler(Handler):
    name = "openssh"
    formats = ["openssh_key"]
    category = "key"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="openssh")
        try:
            with open(path, "rb") as f:
                data = f.read(2 * 1024 * 1024)
        except OSError:
            data = b""
        # OpenSSH 加密私钥: "openssh-key-v1\x00" 头 + ciphername/kdf 在 base64 体内
        if b"openssh-key-v1" in data[:64]:
            res.fields["openssh_format"] = "new"
            res.notes.append("OpenSSH 新格式私钥。若设了口令，john --format=ssh 可爆破。")
        else:
            res.fields["openssh_format"] = "legacy/PEM"
        # 尝试从 base64 体里找 cipher/kdf 名
        import base64
        body = re.sub(rb"-----[^-]+-----", b"", data)
        body = re.sub(rb"\s+", b"", body)
        try:
            dec = base64.b64decode(body + b"=" * ((-len(body)) % 4), validate=False)
            # 解析 openssh-key-v1 结构
            if dec.startswith(b"openssh-key-v1\x00"):
                off = 15
                def rdstr(o):
                    if o + 4 > len(dec):
                        return b"", o
                    ln = int.from_bytes(dec[o:o+4], "big")
                    return dec[o+4:o+4+ln], o+4+ln
                cipher, off = rdstr(off)
                kdf, off = rdstr(off)
                res.fields["cipher"] = cipher.decode("ascii", "ignore")
                res.fields["kdf"] = kdf.decode("ascii", "ignore")
                self.cand(res, cipher.decode("ascii", "ignore"), "field", "ssh_cipher")
        except Exception:
            pass
        return res


@register
class PuttyHandler(Handler):
    name = "putty"
    formats = ["putty_ppk", "ppk"]
    category = "key"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="putty")
        try:
            with open(path, "rb") as f:
                data = f.read(2 * 1024 * 1024)
        except OSError:
            data = b""
        # PuTTY-User-Key-File-2/3: Encryption: aes256-cbc / aes256-ctr
        m = re.search(rb"Encryption:\s*(\S+)", data)
        if m:
            res.fields["encryption"] = m.group(1).decode()
        m = re.search(rb"Comment:\s*(.+)", data)
        if m:
            self.cand(res, m.group(1).decode("utf-8", "ignore"), "field", "ppk_comment")
        res.notes.append("PuTTY 私钥。john --format=putty 可爆破。")
        return res


@register
class GpgHandler(Handler):
    name = "gpg"
    formats = ["gpg_binary", "gpg", "pgp_armor", "pgp_priv", "pgp_pub",
               "pgp_private", "pgp_public"]
    category = "key"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="gpg")
        try:
            with open(path, "rb") as f:
                data = f.read(8 * 1024 * 1024)
        except OSError:
            data = b""
        if b"-----BEGIN PGP" in data:
            res.fields["gpg_form"] = "ascii-armor"
            m = re.search(rb"-----BEGIN PGP (PRIVATE|PUBLIC) KEY BLOCK-----", data)
            if m:
                res.fields["gpg_type"] = m.group(1).decode()
        else:
            res.fields["gpg_form"] = "binary"
            # 解析 OpenPGP 包首
            if data and (data[0] & 0x80):
                tag = data[0] & 0x3F
                res.fields["packet_tag"] = tag
        res.notes.append("GPG/PGP 密钥。john --format=gpg 可爆破（需对称加密私钥）。")
        return res


@register
class Pkcs12Handler(Handler):
    name = "pkcs12"
    formats = ["pkcs12", "p12", "pfx", "java_keystore", "jks"]
    category = "key"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="pkcs12")
        # PKCS#12 是 ASN.1；这里只做识别 + 提取可读字符串
        try:
            with open(path, "rb") as f:
                data = f.read(8 * 1024 * 1024)
        except OSError:
            data = b""
        res.fields["container"] = "PKCS#12/ASN.1"
        # 提取 OID 名称提示
        for oid_name, oid in (("pkcs-9", b"\x06\x09\x2a"), ("friendlyName", b"\x06\x08\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14")):
            if oid in data:
                res.fields.setdefault("oids", []).append(oid_name)
        res.notes.append("PKCS#12/JKS。john --format=pkcsv2 / pfx 相关格式可爆破。")
        return res
