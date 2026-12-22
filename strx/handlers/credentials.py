"""
handlers/credentials.py — 凭据库/密码管理器提串。

参考 john 的 src/keepass2john.c、run/bitwarden2john.py、run/ansible2john.py、
run/keychain2john.py、run/kwallet2john.py、run/pwsafe2john.py 等。

重点实现 KeePass（KDBX3/4，格式已对照 keepass2john.c 核实）、Ansible、
Bitwarden、macOS Keychain、KWallet、Password Safe；其余凭据库做识别 + 字段提取。
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
from typing import Optional

from .base import Handler, HandlerResult, register


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


# ---------------------------------------------------------------------------
# KeePass
# ---------------------------------------------------------------------------

_KDBX_SIG1 = 0x9AA2D903
_KDBX_SIG2_X = 0xB54BFB67      # 2.x
_KDBX_SIG2_PRE = 0xB54BFB66    # pre-release
_KDBX_SIG2_OLD = 0xB54BFB65    # 1.x (KDBX1 文件)

# 头字段 ID
_ENDOFHEADER = 0
_COMMENT = 1
_CIPHERID = 2
_COMPRESSION = 3
_MASTERSEED = 4
_TRANSFORMSEED = 5
_TRANSFORMROUNDS = 6
_ENCRYPTIONIV = 7
_INNERRANDOM = 8
_STREAMSTARTBYTES = 9
_KDFPARAMS = 11

# CipherID 前 4 字节 -> algorithm
_CIPHER_MAP = {
    bytes.fromhex("31c1f2e6"): 0,   # AES
    bytes.fromhex("ad68f29f"): 1,   # Twofish
    bytes.fromhex("d6038a2b"): 2,   # ChaCha20
}

# KDF UUID（前 4 字节，按 john 的显示顺序）
_KDF_AES = "c9d9f39a"
_KDF_ARGON2D = "ef636ddf"
_KDF_ARGON2ID = "9e298b19"


@register
class KeePassHandler(Handler):
    name = "keepass"
    formats = ["keepass", "keepass2", "keepass3", "kdbx", "keepass1"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="keepass")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(32 * 1024 * 1024)
            except OSError:
                data = b""
        if len(data) < 12:
            return res

        sig1 = _u32(data, 0)
        sig2 = _u32(data, 4)
        if sig1 != _KDBX_SIG1:
            res.notes.append("非 KeePass 签名。")
            return res
        res.fields["sig2"] = f"{sig2:08X}"

        if sig2 == _KDBX_SIG2_OLD:
            res.fields["kdbx"] = "1.x"
            res.notes.append("KeePass 1.x (.kdb)。建议用 john 的 keepass 相关格式。")
            return res

        uVersion = _u32(data, 8)
        kdbx_ver = uVersion >> 16
        res.fields["kdbx_version"] = f"{kdbx_ver}.{(uVersion >> 8) & 0xFF}"
        res.fields["uVersion"] = f"{uVersion:08X}"

        dbname = os.path.splitext(os.path.basename(path))[0]

        # 解析头字段循环
        off = 12
        # 对照 keepass2john.c: uVersion < 0x00040000(KDBX4) 用 2 字节字段长度，否则 4 字节
        use32 = uVersion >= 0x00040000
        masterSeed = transformSeed = iv = streamStart = cipherid = b""
        transformRounds = 0
        algorithm = 0
        kdfUuid = ""
        argon2_M = argon2_V = argon2_P = 0
        kdf_salt = b""
        header_end = 0

        while off < len(data):
            field_id = data[off]; off += 1
            if use32:
                if off + 4 > len(data):
                    break
                fsize = _u32(data, off); off += 4
            else:
                if off + 2 > len(data):
                    break
                fsize = _u16(data, off); off += 2
            if off + fsize > len(data):
                break
            payload = data[off:off + fsize]; off += fsize

            if field_id == _ENDOFHEADER:
                header_end = off
                break
            elif field_id == _MASTERSEED:
                masterSeed = payload
            elif field_id == _TRANSFORMSEED:
                transformSeed = payload
            elif field_id == _TRANSFORMROUNDS:
                transformRounds = _u32(payload, 0) if len(payload) >= 4 else 0
            elif field_id == _ENCRYPTIONIV:
                iv = payload
            elif field_id == _STREAMSTARTBYTES:
                streamStart = payload
            elif field_id == _CIPHERID:
                cipherid = payload[:4]
                algorithm = _CIPHER_MAP.get(cipherid, 0)
            elif field_id == _KDFPARAMS:
                kdfUuid, argon2_M, argon2_V, argon2_P, kdf_salt, \
                    kdf_rounds = self._parse_variant_dict(payload)
                if kdf_rounds:
                    transformRounds = kdf_rounds

        res.fields["masterSeed"] = masterSeed.hex()
        res.fields["transformSeed"] = (transformSeed or kdf_salt).hex()
        res.fields["transformRounds"] = transformRounds
        res.fields["iv"] = iv.hex()
        res.fields["streamStartBytes"] = streamStart.hex()
        res.fields["algorithm"] = algorithm
        if kdfUuid:
            res.fields["kdfUuid"] = kdfUuid
            res.fields["argon2"] = {"M": argon2_M, "V": argon2_V, "P": argon2_P}

        if not masterSeed:
            res.notes.append("KeePass：未能提取 MasterSeed。")
            return res

        eff_transform_seed = transformSeed or kdf_salt

        if kdbx_ver < 4:
            # KDBX3: $keepass$*2*<rounds>*<algo>*<masterSeed>*<transformSeed>*<iv>*<streamStart>*<data32>
            data32 = data[header_end:header_end + 32] if header_end else b""
            line = (f"{dbname}:$keepass$*2*{transformRounds}*{algorithm}*"
                    f"{masterSeed.hex()}*{eff_transform_seed.hex()}*{iv.hex()}*"
                    f"{streamStart.hex()}*{data32.hex()}")
            res.john_lines.append(line)
            res.notes.append("已生成 KDBX3 $keepass$ 行（best-effort；"
                             "如爆破失败请用 keepass2john 核对）。")
        else:
            # KDBX4: $keepass$*<ver>*<rounds>*<KdfUuid>*<M>*<V>*<P>*<masterSeed>*<transformSeed>*<header>*<hmac>
            header = data[:header_end] if header_end else data
            # header 之后：32 字节 header hash + 32 字节 header HMAC
            after = data[header_end:]
            header_hmac = after[64:96] if len(after) >= 96 else b""
            uuid_hex = kdfUuid or _KDF_AES
            line = (f"{dbname}:$keepass$*{kdbx_ver}*{transformRounds}*{uuid_hex}*"
                    f"{argon2_M}*{argon2_V}*{argon2_P}*"
                    f"{masterSeed.hex()}*{eff_transform_seed.hex()}*"
                    f"{header.hex()}*{header_hmac.hex()}")
            res.john_lines.append(line)
            res.notes.append("已生成 KDBX4 $keepass$ 行（best-effort；"
                             "如爆破失败请用 keepass2john 核对）。")
        return res

    @staticmethod
    def _parse_variant_dict(payload: bytes):
        """解析 KDF VariantDictionary，返回 (kdfUuid, M, V, P, salt, rounds)。"""
        kdfUuid = ""
        M = V = P = 0
        salt = b""
        rounds = 0
        try:
            # 前 2 字节是 VariantDictionary 版本
            pos = 2
            while pos < len(payload):
                vtype = payload[pos]; pos += 1
                if pos + 4 > len(payload):
                    break
                klen = _u32(payload, pos); pos += 4
                keyName = payload[pos:pos + klen].decode("ascii", "ignore"); pos += klen
                if pos + 4 > len(payload):
                    break
                vlen = _u32(payload, pos); pos += 4
                if pos + vlen > len(payload):
                    break
                value = payload[pos:pos + vlen]; pos += vlen

                if vtype == 0x04:   # uint32
                    val = struct.unpack("<I", value[:4].rjust(4, b"\0"))[0] if value else 0
                    if keyName == "P":
                        P = val
                    elif keyName == "V":
                        V = val
                elif vtype == 0x05:  # uint64
                    val = struct.unpack("<Q", value[:8].rjust(8, b"\0"))[0] if value else 0
                    if keyName in ("R", "I"):
                        rounds = val
                    elif keyName == "M":
                        M = val
                elif vtype == 0x42:  # byte array
                    if keyName == "S":
                        salt = value
                    elif keyName == "$UUID":
                        # UUID 需字节序转换（john 用 JOHNSWAP）
                        if len(value) >= 4:
                            kdfUuid = f"{struct.unpack('<I', value[:4])[0]:08x}"
        except Exception:
            pass
        return kdfUuid, M, V, P, salt, rounds


# ---------------------------------------------------------------------------
# Ansible Vault
# ---------------------------------------------------------------------------

@register
class AnsibleHandler(Handler):
    name = "ansible"
    formats = ["ansible", "ansible_vault"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="ansible")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        if b"$ANSIBLE_VAULT" not in data:
            return res
        try:
            text = data.decode("utf-8", "ignore")
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            # 首行: $ANSIBLE_VAULT;version;cipher
            hdr = lines[0].split(";")
            body = "".join(l for l in lines[1:] if not l.startswith("#"))
            raw = bytes.fromhex(body)
            parts = raw.split(b"\n")
            if len(parts) >= 3:
                salt_b, checksum_b, ct_b = parts[0], parts[1], parts[2]
                # vault 体 hex 解码后，salt/checksum/ct 均为 ASCII hex 串；
                # 与 ansible2john.py 的 .decode("ascii") 对齐（切勿再 .hex() 二次编码）
                salt = salt_b.decode("ascii")
                checksum = checksum_b.decode("ascii")
                ct = ct_b.decode("ascii")
                res.fields.update({"salt": salt, "checksum": checksum,
                                   "ct_len": len(ct_b) // 2})
                dbname = os.path.basename(path)
                res.john_lines.append(
                    f"{dbname}:$ansible$0*0*{salt}*{ct}*{checksum}")
                res.notes.append("Ansible Vault：已生成 $ansible$ 行（固定 10000 轮 PBKDF2-SHA256）。")
        except Exception as e:
            res.notes.append(f"Ansible 解析失败: {e}")
        return res


# ---------------------------------------------------------------------------
# Bitwarden
# ---------------------------------------------------------------------------

@register
class BitwardenHandler(Handler):
    name = "bitwarden"
    formats = ["bitwarden"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="bitwarden")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        # 在 JSON/XML 中找 encKey 与 email
        import base64
        text = data.decode("utf-8", "ignore")
        email_m = re.search(r'"(?:email|userEmail|e-mail)"\s*:\s*"([^"]+)"', text, re.I)
        enckey_m = re.search(r'"encKey"\s*:\s*"([^"]+)"', text, re.I)
        if not enckey_m:
            # XML 形式 <string name="encKey">...</string>
            enckey_m = re.search(r'name="encKey"\s*>([^<]+)<', text)
            if not email_m:
                email_m = re.search(r'name="email"\s*>([^<]+)<', text)
        if enckey_m:
            enc = enckey_m.group(1)
            # encKey 形如 "0.<b64iv>|<b64blob>" 或 "<b64iv>|<b64blob>"
            if "|" in enc:
                iv_part, blob_part = enc.split("|", 1)
            else:
                iv_part, blob_part = enc, ""
            iv_b64 = iv_part[2:] if iv_part.startswith("0.") else iv_part
            try:
                iv = base64.b64decode(iv_b64 + "=" * ((-len(iv_b64)) % 4))
                blob = base64.b64decode(blob_part + "=" * ((-len(blob_part)) % 4)) if blob_part else b""
                email = (email_m.group(1) if email_m else "").lower()
                res.fields.update({"email": email, "iv": iv.hex(), "blob_len": len(blob)})
                dbname = os.path.basename(path)
                res.john_lines.append(
                    f"{dbname}:$bitwarden$0*5000*{email}*{iv.hex()}*{blob.hex()}")
                res.notes.append("Bitwarden：已生成 $bitwarden$ 行（salt=邮箱，5000 轮）。")
            except Exception as e:
                res.notes.append(f"Bitwarden base64 解析失败: {e}")
        else:
            # 新版「密码保护导出」(passwordProtected)：顶层 encrypted:true，
            # data="2.<iv_b64>|<blob_b64>"，salt/kdfType/kdfIterations 为 KDF 参数。
            # blob 是整库密文，远超 john $bitwarden$ 的 BLOBLEN(80)，无法产出兼容行；
            # 这里仅提取 KDF 参数与 iv 作为字段，并给出说明。
            import json as _json
            mod = None
            try:
                mod = _json.loads(text)
            except Exception:
                mod = None
            if isinstance(mod, dict) and mod.get("encrypted") and isinstance(mod.get("data"), str):
                data_str = mod["data"]
                salt = str(mod.get("salt", ""))
                kdf_type = mod.get("kdfType")
                iters = mod.get("kdfIterations")
                iv_hex, blob_len = None, None
                if "|" in data_str:
                    iv_part, blob_part = data_str.split("|", 1)
                    iv_b64 = iv_part[2:] if len(iv_part) > 2 and iv_part[1] == "." else iv_part
                    try:
                        iv_hex = base64.b64decode(iv_b64 + "=" * ((-len(iv_b64)) % 4)).hex()
                        blob_len = len(base64.b64decode(
                            blob_part + "=" * ((-len(blob_part)) % 4)))
                    except Exception:
                        pass
                res.fields.update({
                    "export": "modern password-protected",
                    "salt": salt, "kdfType": kdf_type, "kdfIterations": iters,
                    "kdfMemory": mod.get("kdfMemory"),
                    "kdfParallelism": mod.get("kdfParallelism"),
                    "iv": iv_hex, "blob_len": blob_len,
                })
                kdf_name = {0: "PBKDF2-HMAC-SHA256", 1: "Argon2id",
                            2: "AES-KDF"}.get(kdf_type, str(kdf_type))
                res.notes.append(
                    f"Bitwarden 新版密码保护导出：KDF={kdf_name}，迭代={iters}，"
                    f"salt={salt[:12]}…，iv={iv_hex}，blob={blob_len}B。"
                    "blob 为整库密文、超出 john $bitwarden$ 格式容量，未产出兼容行。")
            else:
                res.notes.append("未找到 Bitwarden encKey 字段。")
        return res


# ---------------------------------------------------------------------------
# macOS Keychain / KWallet / Password Safe / 其他
# ---------------------------------------------------------------------------

@register
class KeychainHandler(Handler):
    name = "keychain"
    formats = ["apple_keychain", "keychain"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="keychain")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                data = b""
        # DbBlob 魔数 FA DE 07 11，从文件尾向前找
        idx = data.rfind(b"\xfa\xde\x07\x11")
        if idx < 0:
            res.notes.append("未发现 Keychain DbBlob 魔数。")
            return res
        blob = data[idx:]
        try:
            # offset+8: u32 BE 密文偏移; +44: salt(20); +64: iv(8); 密文 48
            salt = blob[44:64]
            iv = blob[64:72]
            ct = blob[72:120]
            res.fields.update({"salt": salt.hex(), "iv": iv.hex(), "ct": ct.hex()})
            dbname = os.path.basename(path)
            res.john_lines.append(f"{dbname}:$keychain$*{salt.hex()}*{iv.hex()}*{ct.hex()}")
            res.notes.append("已生成 macOS Keychain $keychain$ 行。")
        except Exception as e:
            res.notes.append(f"Keychain 解析失败: {e}")
        return res


@register
class KWalletHandler(Handler):
    name = "kwallet"
    formats = ["kwallet"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="kwallet")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        if not data.startswith(b"KWALLET\n\r\x00\r\n"):
            res.notes.append("非 KWallet 魔数。")
            return res
        try:
            major = data[12]
            minor = data[13]
            cipher = data[14]
            hash_alg = data[15]
            res.fields.update({"major": major, "minor": minor,
                               "cipher": cipher, "hash": hash_alg})
            # 密文：跳过 hash 块列表后取剩余，截断到 65 字节
            # （简化：取魔数后一段作为候选，实际需解析块列表）
            ct = data[16:16 + 65]
            dbname = os.path.basename(path)
            if minor == 1:
                res.john_lines.append(f"{dbname}:$kwallet$65${ct.hex()}$1$0${ct.hex()}$50000")
            else:
                res.john_lines.append(f"{dbname}:$kwallet$65${ct.hex()}")
            res.notes.append("已生成 KWallet $kwallet$ 行（best-effort；密文偏移需按块列表精确定位）。")
        except Exception as e:
            res.notes.append(f"KWallet 解析失败: {e}")
        return res


@register
class PwsafeHandler(Handler):
    name = "pwsafe"
    formats = ["pwsafe"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="pwsafe")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        if not data.startswith(b"PWS3"):
            return res
        try:
            salt = data[4:36]
            iterations = _u32(data, 36)
            hashv = data[40:72]
            res.fields.update({"salt": salt.hex(), "iterations": iterations,
                               "hash": hashv.hex()})
            dbname = os.path.basename(path)
            res.john_lines.append(
                f"{dbname}:$pwsafe$*3*{salt.hex()}*{iterations}*{hashv.hex()}")
            res.notes.append("已生成 Password Safe $pwsafe$ 行。")
        except Exception as e:
            res.notes.append(f"PWSafe 解析失败: {e}")
        return res


@register
class GenericCredHandler(Handler):
    """其他凭据库（1Password/Enpass/Dashlane/LastPass/Mozilla/钱包）兜底。"""
    name = "generic_cred"
    formats = ["agilekeychain", "cloudkeychain", "enpass", "dashlane", "lastpass",
               "mozilla", "bitcoin_wallet", "electrum", "ethereum", "monero",
               "bitshares", "cardano", "blockchain", "multibit", "coinomi"]
    category = "credential"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="cred")
        res.notes.append(
            "该凭据库/钱包格式参数复杂，建议直接用 john 对应的 *2john 工具生成 hash 行；"
            "本工具的通用提串仍会提取其中的可用字符串。")
        return res
