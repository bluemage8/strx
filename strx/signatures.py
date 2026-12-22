"""
signatures.py — 文件格式魔数(magic signature)检测表。

数据来源（综合研究 John the Ripper openwall/john 得到）：
  - run/*2john.{py,pl} 与 src/*2john.c 各工具的文件头识别逻辑
  - run/lib/ExifTool.pm 的 %magicNumber 表（约 70 条通用魔数）
  - src/*_fmt_plug.c 各格式模块
  - 业界通用魔数知识（file(1)/libmagic）

每条 Signature 描述一种格式的"头部指纹"。检测时读文件头部若干字节做匹配
（支持精确匹配 + 掩码通配 + 文本特征 + 偏移）。

字段:
    name     : 格式名（唯一标识，供 handler 匹配）
    category : 大类 archive/document/credential/database/key/binary/image/
               media/font/disk/text/other
    magic    : 头部魔数(bytes)；None 表示纯文本/扩展名特征
    offset   : 魔数在文件中的偏移（默认 0；负数表示从文件尾计数）
    mask     : 与 magic 等长掩码，0x00 位为通配（默认全精确）
    text     : 文本特征（出现在头部/文件中的字符串），用于 PEM 等非二进制签名
    exts     : 常见扩展名（小写无点），辅助判断
    notes    : 备注
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, List


@dataclass(frozen=True)
class Signature:
    name: str
    category: str
    magic: Optional[bytes] = None
    offset: int = 0
    mask: Optional[bytes] = None
    text: Optional[bytes] = None
    exts: List[str] = field(default_factory=list)
    notes: str = ""

    def matches(self, head: bytes, tail: bytes = b"") -> bool:
        if self.magic is not None:
            off = self.offset
            if off < 0:
                if not tail:
                    return False
                start = len(tail) + off
                if start < 0:
                    return False
                window = tail[start:start + len(self.magic)]
            else:
                end = off + len(self.magic)
                if len(head) < end:
                    return False
                window = head[off:end]
            mask = self.mask if self.mask is not None else b"\xff" * len(self.magic)
            for w, m, k in zip(window, mask, self.magic):
                if (w & m) != (k & m):
                    return False
            return True
        if self.text is not None:
            # 文本特征：在头部或全文搜索（这里用 head + 可选 tail 前缀匹配）
            return head.startswith(self.text) or (tail and tail.startswith(self.text))
        return False


def _s(name, category, magic=None, *, offset=0, mask=None, text=None,
       exts=None, notes="") -> Signature:
    return Signature(name=name, category=category, magic=magic, offset=offset,
                     mask=mask, text=text, exts=exts or [], notes=notes)


# ---------------------------------------------------------------------------
# 签名表
# ---------------------------------------------------------------------------
SIGNATURES: List[Signature] = [

    # ===== 压缩包 / 归档容器 =====
    _s("zip", "archive", b"PK\x03\x04", exts=["zip", "docx", "xlsx", "pptx", "jar",
        "epub", "apk", "odt", "ods", "odp", "ott", "ots", "otp", "war", "ear", "aar", "vsdx"],
       notes="PKZIP 局部文件头；也是 OOXML/ODF/JAR/APK/EPUB 容器"),
    _s("zip", "archive", b"PK\x05\x06", notes="ZIP 中央目录结尾(EOCD)，空档也以此识别"),
    _s("zip", "archive", b"PK\x07\x08", notes="ZIP 数据描述符"),
    _s("7z", "archive", b"7z\xbc\xaf\x27\x1c", exts=["7z"], notes="7-Zip: 37 7A BC AF 27 1C"),
    _s("rar4", "archive", b"Rar!\x1a\x07\x00", exts=["rar"], notes="RAR 3.x/4.x"),
    _s("rar5", "archive", b"Rar!\x1a\x07\x01\x00", exts=["rar"], notes="RAR 5.x"),
    _s("rar_old", "archive", b"RE~^", exts=["rar"], notes="老版 RAR"),
    _s("gzip", "archive", b"\x1f\x8b", exts=["gz", "tgz"], notes="gzip"),
    _s("bzip2", "archive", b"BZh", exts=["bz2"], notes="bzip2"),
    _s("xz", "archive", b"\xfd7zXZ\x00", exts=["xz"], notes="XZ"),
    _s("zstd", "archive", b"\x28\xb5\x2f\xfd", exts=["zst"], notes="Zstandard"),
    _s("lz4", "archive", b"\x04\x22\x4d\x18", exts=["lz4"], notes="LZ4 frame"),
    _s("lzma", "archive", b"\x5d\x00\x00", exts=["lzma"], notes="LZMA(alone)"),
    _s("cab", "archive", b"MSCF", exts=["cab"], notes="MS Cabinet"),
    _s("ar", "archive", b"!<arch>\n", exts=["a", "deb"], notes="Unix ar / Debian 包"),
    _s("tar", "archive", b"ustar", offset=257, exts=["tar"], notes="tar(ustar@257)"),
    _s("iso", "archive", b"CD001", offset=32769, exts=["iso"], notes="ISO 9660@0x8001"),
    _s("rpm", "archive", b"\xed\xab\xee\xdb", exts=["rpm"], notes="RPM"),
    _s("vmdk", "archive", b"KDMV", exts=["vmdk"], notes="VMware VMDK"),
    _s("chm", "archive", b"ITSF", exts=["chm"], notes="MS Compiled HTML Help"),

    # ===== 文档 / 办公 =====
    _s("pdf", "document", b"%PDF-", exts=["pdf"], notes="Adobe PDF"),
    _s("ole2", "document", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
       exts=["doc", "xls", "ppt", "msi", "vsd", "msp", "one", "ost", "pst", "msg", "wiz", "dot", "xlt"],
       notes="OLE2/CFB 容器：旧 Office、MSI、Outlook、OneNote 等"),
    _s("rtf", "document", b"{\\rtf", exts=["rtf"], notes="Rich Text Format"),
    _s("xml", "document", b"<?xml", notes="XML 声明"),
    _s("html", "document", b"<!DOCTYPE html", notes="HTML5"),
    _s("html", "document", b"<html", notes="HTML"),
    _s("onenote", "document", b"\xe4\x52\x5c\x7b\x8c\xd8", exts=["one"], notes="MS OneNote 2013+ (MS-ONESTORE)"),
    _s("accdb", "document", b"Standard ACE DB", offset=4, exts=["accdb", "mdb"],
       notes="MS Access (ACE; 签名位于 offset 4，前置 00 01 00 00)"),
    _s("postscript", "document", b"%!PS", exts=["ps", "eps"], notes="PostScript/EPS"),

    # ===== 数据库 =====
    _s("sqlite", "database", b"SQLite format 3\x00", exts=["db", "sqlite", "sqlite3", "db3"],
       notes="SQLite 数据库"),

    # ===== 可执行 / 二进制 =====
    _s("elf", "binary", b"\x7fELF", exts=["so", "o", "axf", "elf"], notes="ELF"),
    _s("pe", "binary", b"MZ", exts=["exe", "dll", "sys", "ocx", "drv", "cpl", "msi"],
       notes="DOS/PE 可执行（PE\\0\\0 在 e_lfanew 处）"),
    _s("macho64le", "binary", b"\xcf\xfa\xed\xfe", exts=["dylib"], notes="Mach-O 64位小端"),
    _s("macho32le", "binary", b"\xce\xfa\xed\xfe", notes="Mach-O 32位小端"),
    _s("macho64be", "binary", b"\xfe\xed\xfa\xcf", notes="Mach-O 64位大端"),
    _s("macho32be", "binary", b"\xfe\xed\xfa\xce", notes="Mpg-O 32位大端"),
    _s("macho_fat", "binary", b"\xca\xfe\xba\xbe", notes="Mach-O Fat(Universal) / 同 Java class"),
    _s("macho_fat_le", "binary", b"\xbe\xba\xfe\xca", notes="Mach-O Fat 小端"),
    _s("java_class", "binary", b"\xca\xfe\xba\xbe", exts=["class"], notes="Java .class"),
    _s("wasm", "binary", b"\x00asm", exts=["wasm"], notes="WebAssembly"),
    _s("dex", "binary", b"dex\n035\x00", exts=["dex"], notes="Android Dalvik Dex"),

    # ===== 密钥 / 凭据（文本特征） =====
    _s("pem_private", "key", text=b"-----BEGIN PRIVATE KEY-----", exts=["pem", "key"], notes="PKCS#8 私钥"),
    _s("pem_encrypted", "key", text=b"-----BEGIN ENCRYPTED PRIVATE KEY-----", exts=["pem"], notes="加密 PKCS#8"),
    _s("pem_rsa", "key", text=b"-----BEGIN RSA PRIVATE KEY-----", exts=["key"], notes="PKCS#1 RSA"),
    _s("pem_dsa", "key", text=b"-----BEGIN DSA PRIVATE KEY-----", exts=["key"], notes="DSA"),
    _s("pem_ec", "key", text=b"-----BEGIN EC PRIVATE KEY-----", exts=["key"], notes="SEC1 EC"),
    _s("openssh_key", "key", text=b"-----BEGIN OPENSSH PRIVATE KEY-----", exts=["key"], notes="OpenSSH 私钥"),
    _s("pem_cert", "key", text=b"-----BEGIN CERTIFICATE-----", exts=["crt", "cer", "pem"], notes="X.509 证书"),
    _s("pem_public", "key", text=b"-----BEGIN PUBLIC KEY-----", exts=["pem"], notes="SPKI 公钥"),
    _s("pgp_armor", "key", text=b"-----BEGIN PGP", notes="PGP ASCII armor(私钥/公钥/签名)"),
    _s("pgp_priv", "key", text=b"-----BEGIN PGP PRIVATE KEY BLOCK-----", notes="PGP 私钥"),
    _s("pgp_pub", "key", text=b"-----BEGIN PGP PUBLIC KEY BLOCK-----", notes="PGP 公钥"),
    _s("ssh2_key", "key", text=b"---- BEGIN SSH2 PUBLIC KEY ----", notes="SSH2 公钥"),
    _s("ssh2_enc", "key", text=b"---- BEGIN SSH2 ENCRYPTED PRIVAT", notes="SSH2 加密私钥"),
    _s("putty_ppk", "key", text=b"SSH PRIVATE KEY FILE FORMAT 1.1", exts=["ppk"], notes="PuTTY 私钥"),
    _s("openssl_salt", "key", b"Salted__", exts=["enc"], notes="OpenSSL 'SSL' 加盐格式"),
    _s("gpg_binary", "key", notes="GPG 二进制包：需按 OpenPGP packet tag 判定(见 handler)"),
    _s("java_keystore", "key", b"\xfe\xed\xfe\xed", exts=["jks", "keystore"], notes="Java KeyStore"),
    _s("apple_keychain", "key", b"\xfa\xde\x07\x11", exts=["keychain"], notes="Apple Keychain 数据文件"),
    _s("kwallet", "key", b"KWALLET\n\r\x00\r\n", notes="KDE KWallet"),

    # ===== 凭据库 / 钱包 =====
    _s("keepass2", "credential", b"\x03\x4c\x8c\xad", exts=["kdbx"], notes="KeePass 2.x"),
    _s("keepass2b", "credential", b"\x03\x4c\x8c\xbb", exts=["kdbx"], notes="KeePass 2.x(变体)"),
    _s("keepass3", "credential", b"\x03\xd9\xa2\x9a", exts=["kdbx"], notes="KeePass 3/4"),
    _s("dashlane", "credential", b"KWC3", offset=32, notes="Dashlane"),
    _s("electrum", "credential", notes="Electrum 钱包(b64 内含 BIE1)"),
    _s("bitcoin_wallet", "credential", notes="比特币钱包(需按具体格式)"),

    # ===== 磁盘加密 / 系统 =====
    _s("luks", "disk", b"LUKS\xba\xbe", notes="LUKS 磁盘加密"),
    # BitLocker FVE：分区起始为 3 字节 jmp 引导码，随后 -FVE-FS- 位于偏移 3
    # （与 john bitlocker2john.py 的 boot_entry_point=read(3)+header=read(8) 一致）。
    _s("bitlocker", "disk", b"-FVE-FS-", offset=3, notes="BitLocker FVE（签名在分区偏移+3）"),
    # BitLocker To Go：FAT 引导 OEM ID "MSWIN4.1" 亦在偏移 3；注意普通 FAT32 也会命中，
    # 由 BitlockerHandler 的 volume GUID 校验过滤（不产生错误 hash）。
    _s("bitlocker_togo", "disk", b"MSWIN4.1", offset=3, notes="BitLocker To Go（偏移+3，GUID 校验过滤 FAT）"),
    _s("geli", "disk", b"GEOM::ELI", notes="FreeBSD GELI"),
    _s("bestcrypt", "disk", b"LOCOS94 ", notes="BestCrypt"),
    _s("pgpdisk", "disk", b"PGPd", notes="PGPdisk"),
    _s("pgpsda", "disk", b"PGPSDA", notes="PGP Whole Disk Encryption"),
    _s("encdatavault", "disk", b"\xd2\xc3\xb4\xa1", notes="EncDataVault"),
    _s("openbsd_softraid", "disk", b"marcCRAM", notes="OpenBSD SoftRAID"),
    _s("axcrypt", "disk", b"\xc0\xb9\x07\x2e\x4f\x93\xf1\x46\xa0\x15\x79\x2c\xa1\xd9\xe8\x21",
       exts=["axx"], notes="AxCrypt GUID"),
    _s("zed", "disk", b"\x07\x65\x92\x1a\x2a\x07\x74\x53\x47\x52\x07\x33\x61\x71\x93\x00", notes="Zed 加密板"),
    _s("android_backup", "text", b"ANDROID BACKUP\n", exts=["ab"], notes="Android adb backup"),
    _s("hccapx", "credential", b"HCPX", exts=["hccapx"], notes="WSA HCCAPX(393字节/条)"),
    _s("mbr", "disk", b"\x55\xaa", offset=510, notes="MBR 引导签名"),

    # ===== 图像 / 媒体 / 字体 =====
    _s("png", "image", b"\x89PNG\r\n\x1a\n", exts=["png"], notes="PNG"),
    _s("jpeg", "image", b"\xff\xd8\xff", exts=["jpg", "jpeg"], notes="JPEG"),
    _s("gif", "image", b"GIF87a", exts=["gif"], notes="GIF87a"),
    _s("gif", "image", b"GIF89a", exts=["gif"], notes="GIF89a"),
    _s("bmp", "image", b"BM", exts=["bmp"], notes="BMP"),
    _s("tiff_le", "image", b"II\x2a\x00", exts=["tif", "tiff"], notes="TIFF/EXIF 小端"),
    _s("tiff_be", "image", b"MM\x00\x2a", exts=["tif", "tiff"], notes="TIFF/EXIF 大端"),
    _s("psd", "image", b"8BPS", exts=["psd"], notes="Photoshop"),
    _s("exr", "image", b"v/1\x01", exts=["exr"], notes="OpenEXR"),
    _s("jp2", "image", b"\x00\x00\x00\x0cjP  ", exts=["jp2"], notes="JPEG 2000"),
    _s("webp", "image", b"RIFF", notes="WebP(同 RIFF)"),
    _s("riff", "media", b"RIFF", exts=["wav", "avi"], notes="RIFF(WAV/AVI)"),
    _s("flac", "media", b"fLaC", exts=["flac"], notes="FLAC"),
    _s("ogg", "media", b"OggS", exts=["ogg", "oga", "ogv", "opus", "webm"], notes="Ogg"),
    _s("mkv", "media", b"\x1a\x45\xdf\xa3", exts=["mkv", "webm"], notes="Matroska"),
    _s("mp4", "media", b"ftyp", offset=4, exts=["mp4", "m4a", "m4v", "mov", "3gp"], notes="ISO BMFF/MP4/MOV"),
    _s("asf", "media", b"0&\xb2u\x8ef\xcf\x11\xa6\xd9\x00\xaa\x00b\xcel",
       exts=["wma", "wmv", "asf"], notes="ASF/WMA/WMV"),
    _s("swf", "media", b"CWS", exts=["swf"], notes="Swift 压缩"),
    _s("swf", "media", b"FWS", exts=["swf"], notes="Swift"),
    _s("aiff", "media", b"FORM", exts=["aiff", "aif"], notes="AIFF(需校验 AIFC)"),
    _s("truetype", "font", b"\x00\x01\x00\x00", exts=["ttf"], notes="TrueType"),
    _s("opentype", "font", b"OTTO", exts=["otf"], notes="OpenType"),
    _s("woff", "font", b"wOFF", exts=["woff"], notes="WOFF"),
    _s("woff2", "font", b"wOF2", exts=["woff2"], notes="WOFF2"),
    _s("dicom", "image", b"DICM", offset=128, exts=["dcm"], notes="DICOM@128"),
    _s("xcf", "image", b"gimp xcf ", exts=["xcf"], notes="GIMP"),
    _s("indd", "image", b"\x06\x06\xed\xf5\xd8\x1d\xe5\xbd\x31\xef\xe7\xfe\x74\xb7\x1d", exts=["indd"], notes="InDesign"),

    # ===== 纯文本凭据 / 配置（弱签名，靠内容判定） =====
    _s("htpasswd", "text", notes="按行解析 user:$apr1$... 等"),
    _s("unix_passwd", "text", notes="/etc/passwd：user:x:uid:gid:..."),
    _s("sql_dump", "text", notes="SQL dump：INSERT/CREATE TABLE"),
]


def signatures_for_category(category: str) -> List[Signature]:
    return [s for s in SIGNATURES if s.category == category]


def all_signature_names() -> List[str]:
    return sorted({s.name for s in SIGNATURES})
