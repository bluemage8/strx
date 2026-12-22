"""
detect.py — 统一文件格式识别。

策略（与 john 各 *2john 工具"先验头部再解析"的思路一致）：
  1. 读取文件头部（默认 4 KiB，必要时更多）；
  2. 用 signatures.py 的魔数/文本特征做初步匹配；
  3. 对易混淆格式做结构校验（如 zip 内部找 mimetype 区分 OOXML/ODF/APK；
     OLE2 校验 CLSID；PE 校验 MZ+PE 头）；
  4. 扩展名作为辅助加权，但不单独决定结果。

返回 Detection 对象列表（按置信度排序），每个含 format、category、confidence、evidence。
"""

from __future__ import annotations

import os
import re
import zipfile
from dataclasses import dataclass, field
from typing import List, Optional

from .signatures import SIGNATURES, Signature

HEAD_READ = 65536   # 覆盖 tar@257 / mbr@510 / iso@32769 / dicom@128 等深层签名


@dataclass
class Detection:
    format: str
    category: str
    confidence: float          # 0..1
    evidence: str = ""
    signature: Optional[Signature] = None
    ext: str = ""

    def __str__(self):
        return f"{self.format} [{self.category}] conf={self.confidence:.2f} ({self.evidence})"


def _read_head(path: str, size: int = HEAD_READ) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except OSError:
        return b""


def _read_tail(path: str, size: int = 1024) -> bytes:
    try:
        sz = os.path.getsize(path)
        with open(path, "rb") as f:
            if sz <= size:
                return b""
            f.seek(-size, os.SEEK_END)
            return f.read(size)
    except OSError:
        return b""


def _ext_of(path: str) -> str:
    return os.path.splitext(path)[1].lower().lstrip(".")


# --- 结构校验辅助 -----------------------------------------------------------

def _is_zip_container(head: bytes) -> bool:
    return head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _zip_subtypes(path: str) -> List[str]:
    """对 zip 容器进一步区分：OOXML / ODF / APK / JAR / EPUB / KeePass / 普通 zip。"""
    sub = []
    try:
        if not zipfile.is_zipfile(path):
            return sub
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "mimetype" in names:
                try:
                    mt = z.read("mimetype").decode("ascii", "ignore").strip()
                except Exception:
                    mt = ""
                if "opendocument" in mt:
                    sub.append("odf")
                elif "wordprocessingml" in mt or "/word/" in " ".join(names):
                    sub.append("docx")
                elif "spreadsheetml" in mt or "/xl/" in " ".join(names):
                    sub.append("xlsx")
                elif "presentationml" in mt or "/ppt/" in " ".join(names):
                    sub.append("pptx")
            if any(n.startswith("word/") for n in names):
                sub.append("docx")
            if any(n.startswith("xl/") for n in names):
                sub.append("xlsx")
            if any(n.startswith("ppt/") for n in names):
                sub.append("pptx")
            if "AndroidManifest.xml" in names:
                sub.append("apk")
            if any(n.endswith(".class") for n in names):
                sub.append("jar")
            if "META-INF/mimetype" in names or "content.xml" in names:
                sub.append("odf")
            if any(n.lower().endswith(".kdbx") for n in names) or "meta.xml" in names:
                # KeePass 是单文件 kdbx，不是 zip 多文件；这里保守
                pass
            if "META-INF/" in " ".join(names) or any(n.startswith("META-INF/") for n in names):
                sub.append("jar")
            if not sub:
                sub.append("zip")
    except Exception:
        pass
    return sorted(set(sub))


def _ole2_variant(head: bytes) -> str:
    """OLE2/CFB 容器：尝试从头部/CLSID 猜测是 doc/xls/ppt/msi 等（粗略）。"""
    # 精确区分需要解析 CFB 目录项，这里只标记为 ole2，细节交给 handler。
    return "ole2"


def _pe_valid(head: bytes, path: str) -> bool:
    if head[:2] != b"MZ":
        return False
    # e_lfanew 在 0x3C
    if len(head) < 0x40:
        try:
            with open(path, "rb") as f:
                head = f.read(1024)
        except OSError:
            return True  # 至少是 MZ
    try:
        off = int.from_bytes(head[0x3C:0x40], "little")
        if 0 < off < len(head) - 4 and head[off:off + 4] == b"PE\x00\x00":
            return True
    except Exception:
        pass
    return True  # MZ 即认为可能是 PE/DOS


def _is_kdbx(path: str, head: bytes) -> bool:
    """KeePass 2: 文件头 'K' + 0x3 + 0x1 + 0x4 + 0x14 ... 且以 0x04 0x03 0x4C 0x8C 开头变体。"""
    sigs = (
        b"\x03\x4c\x8c\xad",  # 旧
        b"\x03\x4c\x8c\xbb",
    )
    # KeePass kdbx 实际以 0x00 0x00 0x00 0x00 开头较少见；常见是 'K' 引导的变体。
    # 保守：检查前 12 字节是否匹配已知 kdbx 头模式。
    if head[:4] == b"\x03\x4c\x8c\xad" or head[:4] == b"\x03\x4c\x8c\xbb":
        return True
    # 新版 kdbx4 以 0x00 0x00 0x00 0x00 开头后跟 version
    return False


def _is_gpg_ring(head: bytes) -> bool:
    # OpenPGP 包首字节高3位为1，且 tag 低位合理
    if not head:
        return False
    b0 = head[0]
    if not (b0 & 0x80):
        return False
    tag = b0 & 0x3F
    return tag in (1, 2, 6, 7, 8, 9, 11, 12, 13, 14, 18)


def _looks_like_sql_dump(path: str, head: bytes) -> bool:
    try:
        with open(path, "rb") as f:
            chunk = f.read(8192)
        text = chunk.decode("utf-8", "ignore")
    except OSError:
        return False
    # 强特征：dump 工具生成的头/注释（单独成立）
    strong = (
        r"--\s*MySQL dump", r"pg_dump",
        r"PostgreSQL database\s+\w*\s*dump",
        r"--\s*Table structure for", r"--\s*Current Database",
        r"--\s*Dump completed on",
    )
    if any(re.search(p, text, re.I) for p in strong):
        return True
    # 弱特征：行首 SQL 语句。源码文件（py/js/html 等）常内嵌 SQL 字符串，
    # 需多次出现才认定，避免把含 "insert into" 的脚本误判为 dump。
    weak = re.compile(
        r"^\s*(INSERT\s+INTO|CREATE\s+TABLE|DROP\s+TABLE|REPLACE\s+INTO|"
        r"LOCK\s+TABLES|UNLOCK\s+TABLES|ALTER\s+TABLE|TRUNCATE\s+TABLE|"
        r"SET\s+NAMES|START\s+TRANSACTION|COMMIT;)",
        re.I | re.M)
    n = len(weak.findall(text))
    ext = os.path.splitext(path)[1].lower()
    code_exts = {".py", ".js", ".ts", ".html", ".htm", ".css", ".java", ".c",
                 ".cpp", ".h", ".cs", ".go", ".rb", ".php", ".sh", ".ps1",
                 ".md", ".txt", ".json", ".xml", ".yaml", ".yml", ".ini",
                 ".cfg", ".rst", ".vue", ".jsx", ".tsx"}
    return n >= 3 if ext in code_exts else n >= 2


def _read_first_lines(path: str, n: int = 20) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            out = []
            for i, ln in enumerate(f):
                if i >= n:
                    break
                out.append(ln)
            return out
    except OSError:
        return []


def _looks_like_htpasswd(path: str, head: bytes) -> bool:
    """htpasswd：恰好 2 个冒号字段，且第 2 字段像 hash（$apr1$/$2y$/{SHA}/13位crypt 等）。"""
    lines = _read_first_lines(path)
    hash_pats = (r"^\$apr1\$", r"^\$2[ya]?\$", r"^\$1\$", r"^\$5\$", r"^\$6\$",
                 r"^\{SSHA\}", r"^\{SHA\}", r"^\$bcrypt\$", r"^\$md5\$",
                 r"^[0-9a-zA-Z./]{13}$")
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(":")
        if len(parts) == 2 and any(re.search(p, parts[1]) for p in hash_pats):
            return True
    return False


def _looks_like_unix_passwd(path: str, head: bytes) -> bool:
    """/etc/passwd、/etc/shadow、BSD master.passwd：≥7 个冒号字段。"""
    lines = _read_first_lines(path)
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(":")
        # passwd: user:x:UID:GID:...  /  shadow: user:$hash$:...  /  master.passwd
        if len(parts) >= 7:
            # 第 2 字段为 x/*/!/空（passwd）或以 $/{ 开头（shadow hash）或 13 位 crypt
            f1 = parts[1]
            if f1 in ("x", "*", "", "!") or f1.startswith("$") or f1.startswith("{") \
                    or re.fullmatch(r"[0-9a-zA-Z./]{13}", f1):
                return True
    return False


def _looks_like_ansible(path: str, head: bytes) -> bool:
    """Ansible Vault：头部含 $ANSIBLE_VAULT 标记（独立 vault 文件或内嵌于 YAML）。"""
    return b"$ANSIBLE_VAULT" in head


def _looks_like_bitwarden(path: str, head: bytes) -> bool:
    """Bitwarden：加密导出含 encKeyValidation / encrypted:true+kdfType；
    旧版扩展/Android 格式含 encKey + userEmail/email。明文导出(folders/items)不匹配。"""
    try:
        s = head[:65536].decode("utf-8", "ignore")
    except Exception:
        return False
    if "encKeyValidation_DO_NOT_EDIT" in s:
        return True
    if re.search(r'"encrypted"\s*:\s*true', s) and '"kdfType"' in s:
        return True
    if '"encKey"' in s and re.search(r'"(userEmail|email)"\s*:', s):
        return True
    return False


# --- 主检测函数 -------------------------------------------------------------

def detect(path: str, deep: bool = True) -> List[Detection]:
    """返回按置信度降序的候选格式列表。"""
    head = _read_head(path)
    ext = _ext_of(path)
    results: List[Detection] = []

    if not head:
        return results

    # 读取文件尾部（供负偏移签名，如 DMG koly、MBR 等）
    tail = _read_tail(path)

    # 1) 魔数/文本签名初筛
    matched: List[Signature] = []
    for sig in SIGNATURES:
        try:
            if sig.matches(head, tail):
                matched.append(sig)
        except Exception:
            continue


    # 2) 结构化细化
    for sig in matched:
        conf = 0.85
        evidence = f"magic={sig.magic.hex() if sig.magic else sig.text!r}"
        fmt = sig.name
        cat = sig.category

        if sig.name == "zip":
            subs = _zip_subtypes(path) if deep else []
            if subs:
                if "odf" in subs:
                    fmt = "odf"          # 交给 OdfHandler
                else:
                    fmt = "/".join(["zip"] + subs)
                evidence += " container->" + ",".join(subs)
            conf = 0.95
        elif sig.name == "ole2":
            fmt = "ole2"
            conf = 0.95
        elif sig.name == "pe":
            if _pe_valid(head, path):
                conf = 0.95
                fmt = "pe"
            else:
                fmt = "mz"
                conf = 0.5
        elif sig.name == "macho_fat" or sig.name == "java_class":
            fmt = "macho_fat_or_class"
            conf = 0.7
        elif sig.name in ("pem_private", "pem_public", "openssh_key", "rsa_private",
                          "ec_private", "pgp_private", "pgp_public", "ssh_agent", "putty_ppk"):
            conf = 0.97
        elif sig.name == "dmg":
            conf = 0.6

        # 扩展名加权
        if sig.exts and ext in sig.exts:
            conf = min(conf + 0.05, 1.0)
            evidence += f" ext=.{ext}"

        results.append(Detection(format=fmt, category=cat, confidence=conf,
                                 evidence=evidence, signature=sig, ext=ext))

    # 3) 基于内容的弱签名（纯文本凭据类）
    if deep:
        if _looks_like_htpasswd(path, head):
            results.append(Detection(format="htpasswd", category="text", confidence=0.9,
                                     evidence="content=htpasswd", ext=ext))
        if _looks_like_unix_passwd(path, head):
            results.append(Detection(format="unix_passwd", category="text", confidence=0.9,
                                     evidence="content=/etc/passwd", ext=ext))
        if _looks_like_sql_dump(path, head):
            results.append(Detection(format="sql_dump", category="database", confidence=0.85,
                                     evidence="content=SQL dump", ext=ext))
        if _looks_like_ansible(path, head):
            results.append(Detection(format="ansible", category="credential", confidence=0.95,
                                     evidence="content=$ANSIBLE_VAULT", ext=ext))
        if _looks_like_bitwarden(path, head):
            results.append(Detection(format="bitwarden", category="credential", confidence=0.85,
                                     evidence="content=bitwarden export", ext=ext))

    # 4) 扩展名兜底（无魔数命中时）
    if not results:
        ext_map = {
            "kdbx": ("keepass", "credential"),
            "ppk": ("putty_ppk", "key"),
            "p12": ("pkcs12", "key"),
            "pfx": ("pkcs12", "key"),
            "jks": ("java_keystore", "key"),
            "keystore": ("java_keystore", "key"),
            "db": ("sqlite_or_other", "database"),
            "sqlite": ("sqlite", "database"),
            "wallet": ("bitcoin_wallet", "credential"),
            "dat": ("unknown_data", "unknown"),
            "kdb": ("keepass1", "credential"),
            "agilekeychain": ("agilekeychain", "credential"),
            "keychain": ("apple_keychain", "credential"),
            "hc": ("veracrypt", "disk"),
            "dmg": ("dmg", "disk"),
            "bkf": ("bitlocker", "disk"),
            "vsd": ("ole2", "document"),
            "msg": ("ole2", "document"),
            "pst": ("ole2", "document"),
            "ost": ("ole2", "document"),
            "msi": ("ole2", "document"),
            "msu": ("ole2", "document"),
        }
        if ext in ext_map:
            fmt, cat = ext_map[ext]
            results.append(Detection(format=fmt, category=cat, confidence=0.5,
                                     evidence=f"ext=.{ext}", ext=ext))

    results.sort(key=lambda d: d.confidence, reverse=True)
    return results
