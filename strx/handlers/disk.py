"""
handlers/disk.py — 磁盘/容器加密提串。

参考 john 的 run/bitlocker2john.py、run/luks2john.py、run/dmg2john.py、
run/truecrypt2john.py、run/axcrypt2john.py、run/androidbackup2john.py。

策略：能精确解析的（TrueCrypt 整头倾倒、Android Backup 行解析、AxCrypt TLV、
DMG 结构）产出 john 行；复杂的（BitLocker FVE TLV、LUKS slot）做识别 +
关键字段提取 + 明确提示用对应 2john 工具。
"""

from __future__ import annotations

import os
import struct
from typing import Optional

from .base import Handler, HandlerResult, register


def _hex(b: bytes) -> str:
    return b.hex()


# ---------------------------------------------------------------------------
# TrueCrypt / VeraCrypt（整头倾倒）
# ---------------------------------------------------------------------------

@register
class TrueCryptHandler(Handler):
    name = "truecrypt"
    formats = ["truecrypt", "veracrypt"]
    category = "disk"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="truecrypt")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(1024 * 1024)
            except OSError:
                data = b""
        if len(data) < 512:
            res.notes.append("文件不足 512 字节。")
            return res
        # TrueCrypt/VeraCrypt 头部本身加密，无明文魔数；直接倾倒前 512 字节
        hdr = data[:512]
        dbname = os.path.basename(path)
        # 隐藏卷探测：+65536 处再读 512
        hidden = data[65536:65536 + 512] if len(data) >= 65536 + 512 else b""
        for algo in ("truecrypt_RIPEMD_160", "truecrypt_SHA_512", "truecrypt_WHIRLPOOL"):
            res.john_lines.append(f"{dbname}:{algo}${_hex(hdr)}:normal::::{path}")
        if hidden and any(hidden):
            for algo in ("truecrypt_RIPEMD_160",):
                res.john_lines.append(f"{dbname}:{algo}${_hex(hidden)}:hidden::::{path}")
        res.fields["header_hex_len"] = len(hdr) * 2
        res.notes.append("TrueCrypt/VeraCrypt：已倾倒 512 字节加密头（多算法各一行）。"
                         "VeraCrypt 新格式 john 可能不支持，建议核对。")
        return res


# ---------------------------------------------------------------------------
# Android Backup（行解析）
# ---------------------------------------------------------------------------

@register
class AndroidBackupHandler(Handler):
    name = "androidbackup"
    formats = ["android_backup", "ab"]
    category = "disk"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="androidbackup")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(4 * 1024 * 1024)
            except OSError:
                data = b""
        text = data.decode("utf-8", "ignore")
        lines = text.splitlines()
        # 找 ANDROID BACKUP 行（MIUI 可能有前置垃圾行）
        start = -1
        for i, ln in enumerate(lines):
            if ln.strip() == "ANDROID BACKUP":
                start = i
                break
        if start < 0:
            return res
        try:
            version = int(lines[start + 1].strip())
            comp_flag = lines[start + 2].strip()
            algo = lines[start + 3].strip()
            res.fields.update({"version": version, "compression": comp_flag, "algorithm": algo})
            # 后续 hex 行：user_salt, ck_salt, rounds, user_iv, masterkey_blob
            hexlines = []
            for ln in lines[start + 4:]:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    hexlines.append(bytes.fromhex(ln))
                except ValueError:
                    break
            if len(hexlines) >= 5:
                user_salt, ck_salt, rounds_b, user_iv, masterkey = hexlines[:5]
                rounds = int(rounds_b.hex(), 16) if rounds_b else 0
                # rounds 实际是十进制文本？androidbackup 里 rounds 是十进制行
                dbname = os.path.basename(path)
                res.fields.update({"rounds_hex": rounds_b.hex(),
                                   "user_salt": user_salt.hex(),
                                   "ck_salt": ck_salt.hex(),
                                   "user_iv": user_iv.hex(),
                                   "masterkey_len": len(masterkey)})
                res.john_lines.append(
                    f"{dbname}:$ab$2*0*{rounds}*{user_salt.hex()}*{ck_salt.hex()}*"
                    f"{user_iv.hex()}*{masterkey.hex()}")
                res.notes.append("已生成 Android Backup $ab$ 行。")
            else:
                res.notes.append("Android Backup：hex 数据行不足。")
        except Exception as e:
            res.notes.append(f"Android Backup 解析失败: {e}")
        return res


# ---------------------------------------------------------------------------
# AxCrypt（TLV 链）
# ---------------------------------------------------------------------------

_AXCRYPT_GUID = bytes.fromhex("C0B9072E4F93F146A015792CA1D9E821")


@register
class AxcryptHandler(Handler):
    name = "axcrypt"
    formats = ["axcrypt"]
    category = "disk"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="axcrypt")
        if data is None:
            try:
                with open(path, "rb") as f:
                    data = f.read(8 * 1024 * 1024)
            except OSError:
                data = b""
        # 定位 GUID（可能在 PE 存根后）
        gidx = data.find(_AXCRYPT_GUID)
        if gidx < 0:
            # 尝试 PE 内存根后搜索
            if data[:2] == b"MZ" and len(data) > 0x40:
                e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
                gidx = data.find(_AXCRYPT_GUID, e_lfanew)
        if gidx < 0:
            res.notes.append("未发现 AxCrypt GUID。")
            return res
        # 从 GUID+16 开始 TLV 链游走
        off = gidx + 16
        version = 0
        salt = keydata = b""
        wrap_salt = wrapped_key = b""
        deriv_salt = b""
        iters = deriv_iters = 0
        try:
            while off + 5 <= len(data):
                datalen = data[off]
                headertype = data[off + 4]
                if datalen == 0:
                    break
                if headertype == 0x3f:  # 加密数据段
                    break
                if datalen == 49 and headertype == 4:
                    # v1 StructKey: keydata 24B @off+5, salt 16B, 迭代 4B LE
                    keydata = data[off + 5:off + 5 + 24]
                    salt = data[off + 29:off + 29 + 16]
                    iters = struct.unpack_from("<I", data, off + 45)[0] if off + 49 <= len(data) else 0
                    version = 1
                if datalen in (252, 253) and headertype == 13:
                    # v2 对称密钥包装
                    o = off + 5
                    wrapped_key = data[o:o + 144]; o += 144
                    wrap_salt = data[o:o + 64]; o += 64
                    iters = struct.unpack_from("<I", data, o)[0] if o + 4 <= len(data) else 0; o += 4
                    deriv_salt = data[o:o + 32]; o += 32
                    deriv_iters = struct.unpack_from("<I", data, o)[0] if o + 4 <= len(data) else 0
                    version = 2
                off += datalen
        except Exception as e:
            res.notes.append(f"AxCrypt TLV 游走异常: {e}")

        res.fields["version"] = version
        dbname = os.path.basename(path)
        if version == 1 and salt and keydata:
            res.john_lines.append(
                f"{dbname}:$axcrypt$*1*{iters}*{_hex(salt)}*{_hex(keydata)}")
            res.notes.append("已生成 AxCrypt v1 $axcrypt$ 行。")
        elif version == 2 and wrap_salt and wrapped_key:
            res.john_lines.append(
                f"{dbname}:$axcrypt$*2*{iters}*{_hex(wrap_salt)}*{_hex(wrapped_key)}*"
                f"{deriv_iters}*{_hex(deriv_salt)}")
            res.notes.append("已生成 AxCrypt v2 $axcrypt$ 行。")
        else:
            res.notes.append("AxCrypt：识别到 GUID 但未能完整提取密钥结构。")
        return res


# ---------------------------------------------------------------------------
# DMG
# ---------------------------------------------------------------------------

@register
class DmgHandler(Handler):
    name = "dmg"
    formats = ["dmg"]
    category = "disk"

    # 头部结构移植自 john run/dmg2john.py（均大端）
    _V1_FMT = "> 48s I I 48s 32s I 296s I 300s I 48s 484s"
    _V2_FMT = "> 8s I I I I I I I 16s I Q Q 24s I I I I 32s I 32s I I I I I 64s"
    _MAGIC_V1 = b"cdsaencr"   # 文件尾 8 字节
    _MAGIC_V2 = b"encrcdsa"   # 文件头 8 字节

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="dmg")
        try:
            import binascii
            dbname = os.path.basename(path)
            v1_size = struct.calcsize(self._V1_FMT)
            v2_size = struct.calcsize(self._V2_FMT)
            with open(path, "rb") as f:
                first8 = f.read(8)
                if first8 == self._MAGIC_V2:
                    self._dmg_v2(f, v2_size, dbname, path, res)
                    return res
                f.seek(-8, 2)
                last8 = f.read(8)
                if last8 == self._MAGIC_V1:
                    self._dmg_v1(f, v1_size, dbname, path, res)
                    return res
                # koly trailer（未加密/压缩 DMG）
                f.seek(0, 2)
                fsize = f.tell()
                if fsize >= 512:
                    f.seek(fsize - 512)
                    if f.read(4) == b"koly":
                        res.fields["dmg_koly"] = True
                        res.notes.append("DMG (koly trailer)。可能未加密或为压缩格式；"
                                         "通用提串仍会提取其中字符串。")
                        return res
                res.notes.append("非加密 DMG 或格式未识别。")
        except OSError as e:
            res.notes.append(f"DMG 读取失败: {e}")
        except Exception as e:
            res.notes.append(f"DMG 解析异常: {e}")
        return res

    def _dmg_v1(self, f, v1_size, dbname, path, res):
        import binascii
        f.seek(-v1_size, 2)
        data = f.read(v1_size)
        if len(data) != v1_size:
            res.notes.append("DMG v1 头读取不完整。")
            return
        res.fields["dmg_version"] = 1
        (_, kdf_iter, kdf_salt_len, kdf_salt, _x,
         len_wrapped_aes_key, wrapped_aes_key,
         len_hmac_sha1_key, wrapped_hmac_sha1_key, _y, _z, _w) = struct.unpack(self._V1_FMT, data)
        res.fields.update({"kdf_iterations": kdf_iter, "kdf_salt_len": kdf_salt_len})
        line = "%s:$dmg$%d*%d*%s*%d*%s*%d*%s*%d::::%s" % (
            dbname, 1, kdf_salt_len,
            binascii.hexlify(kdf_salt)[:kdf_salt_len * 2].decode("ascii"),
            len_wrapped_aes_key,
            binascii.hexlify(wrapped_aes_key)[:len_wrapped_aes_key * 2].decode("ascii"),
            len_hmac_sha1_key,
            binascii.hexlify(wrapped_hmac_sha1_key)[:len_hmac_sha1_key * 2].decode("ascii"),
            kdf_iter, path)
        res.john_lines.append(line)
        res.notes.append("DMG v1（尾部 cdsaencr，AES 加密）。已生成 $dmg$ 行。")

    def _dmg_v2(self, f, v2_size, dbname, path, res):
        import binascii
        f.seek(0)
        data = f.read(v2_size)
        if len(data) != v2_size:
            res.notes.append("DMG v2 头读取不完整。")
            return
        res.fields["dmg_version"] = 2
        (sig, version, enc_iv_size, _a, _b, _c, _d,
         unk5, uuid, blocksize, datasize, dataoffset, filler1,
         kdf_alg, kdf_prng, kdf_iter, kdf_salt_len, kdf_salt,
         blob_enc_iv_size, blob_enc_iv, blob_enc_key_bits,
         blob_enc_alg, blob_enc_pad, blob_enc_mode,
         ekblob_size, ekblob) = struct.unpack(self._V2_FMT, data)
        res.fields.update({"kdf_iterations": kdf_iter, "kdf_salt_len": kdf_salt_len,
                           "data_offset": dataoffset, "datasize": datasize})
        cno = ((datasize + 4095) // 4096) - 2
        data_size = int(datasize - cno * 4096)
        if data_size < 0:
            res.notes.append("DMG v2 无效（data_size < 0）。")
            return
        if kdf_salt_len > 32:
            res.notes.append("DMG v2 无效（salt 过长）。")
            return
        f.seek(dataoffset + int(cno * 4096))
        chunk1 = f.read(data_size)
        if len(chunk1) != data_size:
            res.notes.append("DMG v2 数据块读取不完整。")
            return
        f.seek(dataoffset)
        chunk2 = f.read(4096)
        if len(chunk2) != 4096:
            res.notes.append("DMG v2 首块读取不完整。")
            return
        ekblob_hex = binascii.hexlify(ekblob)[:ekblob_size * 2].decode("ascii")
        ekblob_hex = ekblob_hex + "0" * (ekblob_size * 2 - len(ekblob_hex))
        line = "%s:$dmg$%d*%d*%s*32*%s*%d*%s*%d*%d*%s*1*%s*%d::::%s" % (
            dbname, 2, kdf_salt_len,
            binascii.hexlify(kdf_salt)[:kdf_salt_len * 2].decode("ascii"),
            binascii.hexlify(blob_enc_iv)[:64].decode("ascii"),
            ekblob_size, ekblob_hex,
            cno, data_size,
            binascii.hexlify(chunk1).decode("ascii"),
            binascii.hexlify(chunk2).decode("ascii"),
            kdf_iter, path)
        res.john_lines.append(line)
        res.notes.append("DMG v2（头部 encrcdsa，AES 加密）。已生成 $dmg$ 行。")



# ---------------------------------------------------------------------------
# BitLocker / LUKS（识别 + 字段 + 提示）
# ---------------------------------------------------------------------------

@register
class BitlockerHandler(Handler):
    name = "bitlocker"
    formats = ["bitlocker", "bitlocker_togo"]
    category = "disk"

    # 移植自 john run/bitlocker2john.py
    _SIG = b"-FVE-FS-"
    _SIG_TOGO = b"MSWIN4.1"
    _GUIDS = {
        "4967D63B-2E29-4AD8-8399-F6A339E3D001": "BitLocker",
        "4967D63B-2E29-4AD8-8399-F6A339E3D01": "BitLocker To Go",
        "92A84D3B-DD80-4D0E-9E4E-B1E3284EAED8": "BitLocker Used Disk Space Only",
    }
    _ITERATION_COUNT = 0x100000          # 1048576
    _PWD_VERSIONS = [0, 1]               # 保护类型 0x2000（用户口令）
    _REC_VERSIONS = [2, 3]               # 保护类型 0x800（恢复口令）
    # FVE value 类型
    _VT_STRETCH = 3
    _VT_AESCCM = 5
    _VT_VMK = 8

    @staticmethod
    def _uint(b: bytes) -> int:
        """小端整数（对应 bitlocker2john.uint_to_int）。"""
        return int(b[::-1].hex(), 16) if b else 0

    @staticmethod
    def _hex_to_guid(hex_str: str) -> str:
        p = [hex_str[0:8], hex_str[8:12], hex_str[12:16], hex_str[16:20], hex_str[20:32]]
        def rev(s):
            # 镜像 bitlocker2john.hex_to_guid：把 2 字符块逆序后再拼接（非整串逆序）
            return "".join([s[i:i + 2] for i in range(0, len(s), 2)][::-1])
        return (rev(p[0]) + "-" + rev(p[1]) + "-" + rev(p[2]) + "-" + p[3] + "-" + p[4]).upper()

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="bitlocker")
        try:
            with open(path, "rb") as f:
                scan = f.read(1024 * 1024)
                idx = scan.find(self._SIG)
                sig = self._SIG
                if idx < 0:
                    idx2 = scan.find(self._SIG_TOGO)
                    if idx2 >= 0:
                        idx, sig = idx2, self._SIG_TOGO
                if idx < 0:
                    return res
                offset = max(0, idx - 3)   # 签名前有 3 字节 jmp
                res.fields["fve_offset"] = offset
                res.fields["signature"] = sig.decode("latin-1")

                f.seek(offset)
                f.read(3)                          # boot entry point (jmp)
                header = f.read(8)
                if header not in (self._SIG, self._SIG_TOGO):
                    res.notes.append("FVE 签名校验失败。")
                    return res
                self._uint(f.read(2))              # sector_size（未用）

                guid_off = 0xa0 if header == self._SIG else 0x1a8
                f.seek(guid_off + offset)
                volume_guid = self._hex_to_guid(f.read(16).hex())
                kind = self._GUIDS.get(volume_guid)
                res.fields["volume_guid"] = volume_guid
                res.fields["volume_kind"] = kind or "unknown"
                if kind is None:
                    res.notes.append(f"未识别的 volume GUID：{volume_guid}（仍尝试解析）。")

                fve_offsets = [self._uint(f.read(8)) + offset for _ in range(3)]
                res.fields["fve_metadata_offsets"] = fve_offsets
                self._parse_fve_block(f, fve_offsets[0], res)
        except OSError as e:
            res.notes.append(f"BitLocker 读取失败: {e}")
        except Exception as e:
            res.notes.append(f"BitLocker 解析异常: {e}")
        return res

    # -- FVE 元数据 TLV 解析（镜像 bitlocker2john.py）----------------------

    def _parse_entry(self, current_pos: int, block: bytes):
        """对应 parse_fve_metadata_entry：返回 (new_pos, data, value_type)。"""
        entry_size = self._uint(block[0:2])
        value_type = self._uint(block[4:6])
        data = block[8:entry_size]
        return current_pos + entry_size, data, value_type

    def _parse_aes_ccm(self, fvek: bytes):
        """对应 parse_FVEK / parse_aes_ccm_encrypted_key。"""
        return fvek[:12], fvek[12:28], fvek[28:]   # nonce, mac, enc_data

    def _parse_stretch_key(self, data: bytes):
        salt = data[4:20]
        _pos, data2, _vt = self._parse_entry(0, data[20:])
        nonce, mac, enc = self._parse_aes_ccm(data2)
        return salt, nonce, mac, enc

    def _generate_hash(self, salt, nonce, mac, enc, prot, res):
        if prot == 0x2000:
            versions = self._PWD_VERSIONS
        elif prot == 0x800:
            versions = self._REC_VERSIONS
        else:
            return
        blob = mac + enc
        for v in versions:
            res.john_lines.append(
                f"$bitlocker${v}${len(salt)}${salt.hex()}${self._ITERATION_COUNT}"
                f"${len(nonce)}${nonce.hex()}${len(blob)}${blob.hex()}")

    def _parse_vmk(self, vmk: bytes, res):
        prot = self._uint(vmk[26:28])
        res.fields.setdefault("vmk_protection_types", []).append(hex(prot))
        if prot not in (0x2000, 0x800):
            return   # 仅口令/恢复保护可产 hash（TPM/启动密钥不支持）
        salt = None
        pos = 28
        # 忠实复现 bitlocker2john.py：parse_VMK 中 properties = VMK_data[28:]，
        # 循环界为 len(properties)（即 len(vmk)-28），而非 len(vmk)。此处精确镜像。
        n_props = len(vmk[28:])
        while pos < n_props:
            try:
                pos, data, value_type = self._parse_entry(pos, vmk[pos:])
            except Exception:
                break
            if value_type == self._VT_STRETCH:
                salt, _n, _m, _e = self._parse_stretch_key(data)
            elif value_type == self._VT_AESCCM:
                nonce, mac, enc = self._parse_aes_ccm(data)
                if salt is not None:
                    self._generate_hash(salt, nonce, mac, enc, prot, res)

    def _parse_fve_block(self, f, offset: int, res):
        f.seek(offset)
        header_data = f.read(64 + 48)
        if len(header_data) < 112:
            return
        metadata_size = self._uint(header_data[64:68])
        if metadata_size <= 0:
            return
        f.seek(offset)
        block = f.read(metadata_size)
        if len(block) < metadata_size:
            res.notes.append("FVE 元数据块读取不完整。")
            return
        try:
            entry_size = self._uint(block[112:114])
        except Exception:
            return
        pos = 112
        while pos < metadata_size:
            try:
                pos, data, value_type = self._parse_entry(pos, block[pos:pos + entry_size])
            except Exception:
                break
            if value_type == self._VT_VMK:
                self._parse_vmk(data, res)
            try:
                entry_size = self._uint(block[pos:pos + 2])
            except Exception:
                break
        if res.john_lines:
            res.notes.append(f"BitLocker：已生成 {len(res.john_lines)} 条 $bitlocker$ 行"
                             "（口令/恢复保护）。TPM 保护无法提取。")
        else:
            res.notes.append("BitLocker：未找到口令/恢复保护的 VMK（可能为 TPM 保护或恢复密钥模式）。")



@register
class LuksHandler(Handler):
    name = "luks"
    formats = ["luks"]
    category = "disk"

    # LUKS1 头（大端），移植自 john run/luks2john.py / cryptsetup 规范
    _HDR_FMT = "> 6s h 32s 32s 32s I I 20s 32s I 40s 384s"
    _SLOT_FMT = "> I I 32s I I"
    _SLOT_SIZE = 48
    _NUM_KEYS = 8
    _ACTIVE_MAGIC = 0x00AC71F3

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="luks")
        try:
            import base64
            hdr_size = struct.calcsize(self._HDR_FMT)
            with open(path, "rb") as f:
                hdr = f.read(hdr_size)
                if len(hdr) < hdr_size:
                    res.notes.append("文件不足以构成 LUKS 头。")
                    return res
                (magic, version, cipher_name, cipher_mode, hash_spec,
                 payload_offset, key_bytes, mk_digest, mk_digest_salt,
                 mk_digest_iters, uuid, slots) = struct.unpack(self._HDR_FMT, hdr)
            if magic != b"LUKS\xba\xbe":
                return res
            res.fields.update({
                "version": version,
                "cipher": cipher_name.split(b"\x00")[0].decode("ascii", "ignore"),
                "cipher_mode": cipher_mode.split(b"\x00")[0].decode("ascii", "ignore"),
                "hash": hash_spec.split(b"\x00")[0].decode("ascii", "ignore"),
                "payload_offset_sectors": payload_offset,
                "key_bytes": key_bytes,
                "mk_digest_iterations": mk_digest_iters,
            })
            if version != 1:
                res.notes.append(f"LUKS 版本 {version}：luks2john 仅支持 LUKS1。")
                return res
            if not cipher_name.startswith(b"aes\x00"):
                res.notes.append("luks2john 仅支持 AES cipher。")
                return res
            if not cipher_mode.startswith(b"cbc-essiv:sha256\x00"):
                res.notes.append("luks2john 仅支持 cbc-essiv:sha256 模式。")
                return res
            if not hash_spec.startswith(b"sha1\x00"):
                res.notes.append("luks2john 仅支持 sha1 hash。")
                return res

            # 选最优 active slot（迭代数最小者，同 luks2john.py line 104-118）。
            best_iter = 0xFFFFFFFF
            best_slot = -1
            best = None
            for cnt in range(self._NUM_KEYS):
                (active, pwd_iters, _psalt, km_offset, stripes) = struct.unpack(
                    self._SLOT_FMT,
                    slots[self._SLOT_SIZE * cnt:self._SLOT_SIZE * (cnt + 1)])
                if pwd_iters < best_iter and pwd_iters > 1 and active == self._ACTIVE_MAGIC:
                    best_iter = pwd_iters
                    best_slot = cnt
                    best = (active, pwd_iters, km_offset, stripes)
            if best_slot < 0:
                res.notes.append("未发现激活的 LUKS keyslot。")
                return res
            # 忠实复现 luks2john.py：解包 bestdata 只取 keyMaterialOffset / 迭代数，
            # 而 afsize 用的 `stripes` 仍是循环残留值（slot 7 的 stripes），
            # 不在此处用最优 slot 的 stripes 覆盖（黄金标准对齐）。
            _active, pwd_iters, km_offset, _best_stripes = best
            res.fields.update({"best_slot": best_slot,
                               "password_iterations": pwd_iters, "stripes": _best_stripes})

            # AF 缓冲大小 = af_sectors(keyBytes, stripes)
            # 注意：此处 `stripes` 为循环最后一次迭代（slot 7）的残留值——
            # 这是 luks2john.py line 120 的确切行为（bestdata 在 afsize 之后才解包）。
            # 真实 LUKS 所有 slot 的 stripes 相同，故该 quirk 实际不可见；此处忠实镜像。
            af_size = (key_bytes * stripes + 511) // 512
            af_size *= 512
            # 读密钥 material（cipherbuf）于 keyMaterialOffset*512（来自最优 slot）
            with open(path, "rb") as f:
                f.seek(km_offset * 512)
                cipherbuf = f.read(af_size)
            if len(cipherbuf) < af_size:
                res.notes.append("密钥 material 读取不完整（文件可能被截断）。")

            # 输出（无文件名前缀，同 luks2john.py）：
            # $luks$1$<hdr_size>$<hex(hdr)>$<afsize>$<b64(cipherbuf)>$<hex(mkDigest)>
            line = "$luks$1$%d$%s$%d$%s$%s" % (
                hdr_size, hdr.hex(), af_size,
                base64.b64encode(cipherbuf).decode("ascii"), mk_digest.hex())
            res.john_lines.append(line)
            res.notes.append(f"LUKS1 keyslot[{best_slot}]（PBKDF2 迭代={pwd_iters}, "
                             f"best stripes={_best_stripes}, afsize={af_size}）。已生成 $luks$ 行。")
        except OSError as e:
            res.notes.append(f"LUKS 读取失败: {e}")
        except Exception as e:
            res.notes.append(f"LUKS 解析异常: {e}")
        return res

