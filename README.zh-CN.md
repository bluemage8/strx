# strx — 统一文件提串工具

**[English](README.md) | 中文**

**strx**（string extractor）把 [John the Ripper](https://github.com/openwall/john)（jumbo）
中各类 `*2john` 工具与 `*_fmt` 格式模块的"按格式提串"能力，合并成一个**与格式无关的统一入口**：

```
任意文件  →  格式识别  →  通用提串(ASCII/UTF-16/UTF-8/Base64/Hex/模式/关键字)
                         →  格式专属结构化提串(handler，产出 john 兼容行 + 字段)
```

无论目标是压缩包、PDF、Office、SQLite、密钥、凭据库、磁盘镜像，还是一段内存转储、
一段 base64、一个二进制可执行文件，`strx` 都能给出统一的候选字符串输出，并尽量产出
可直接喂给 John the Ripper 的 hash 行。

- **零依赖**：纯 Python 3.8+ 标准库实现；也提供**免安装的 Windows 单文件 exe**（见下）。
- **31 个格式 handler**、约 90 条魔数签名、**237 条 hash 形态识别规则**（对照 hashcat
  官方 828 个 example hashes 系统补齐）。

---

## 目录

- [安装](#安装)
- [快速上手](#快速上手)
- [输出模式](#输出模式)
- [过滤选项](#过滤选项)
- [提取引擎](#提取引擎)
- [格式识别](#格式识别)
- [Hash 形态识别与 hashcat 覆盖](#hash-形态识别与-hashcat-覆盖)
- [专属处理器（handler）](#专属处理器handler)
- [典型工作流示例](#典型工作流示例)
- [Windows 独立 exe](#windows-独立-exe)
- [项目结构](#项目结构)
- [扩展：添加新格式 handler](#扩展添加新格式-handler)
- [局限与说明](#局限与说明)
- [性能与调优](#性能与调优)
- [许可](#许可)

---

## 安装

**方式一：Windows 独立 exe（推荐，无需安装 Python）**

从 [Releases](https://github.com/bluemage8/strx/releases) 下载 `strx-vX.Y.Z-win64.exe`，
直接运行：

```powershell
.\strx-v0.1.1-win64.exe secret.zip
```

**方式二：pip 安装（任意平台，Python 3.8+）**

```bash
pip install git+https://github.com/bluemage8/strx.git
strx secret.zip          # 安装后提供 strx 命令
```

**方式三：源码运行（零安装）**

```bash
python -m strx <file> [options]    # 在仓库根目录
```

可选增强：安装 `olefile` 可让 MS Office(OLE2) 的深度解析生效（非必需）：

```bash
pip install olefile        # 或 pip install "strx[office]"
```

---

## 快速上手

```bash
# 报告模式（默认）：识别格式 + 提串摘要
strx secret.zip

# 只导出候选字符串（每行一个，可直接管道给 john 当字典）
strx --wordlist secret.zip > candidates.txt
john --wordlist=candidates.txt hash.txt

# 输出 john 兼容 hash 行（来自格式 handler / hash 识别）
strx --john etc_passwd

# 结构化 JSON（便于二次处理）
strx --json --output result.json document.pdf

# 只看格式 handler 提取的结构化字段
strx --fields keepass.kdbx

# 递归扫描整个目录
strx --recursive ./evidence/

# 过滤：最小长度 6、最小熵 2.5、必须含数字
strx --min-len 6 --min-entropy 2.5 --charset d binary.bin
```

（源码运行时把 `strx` 换成 `python -m strx`。）

---

## 输出模式

| 模式 | 参数 | 说明 |
|------|------|------|
| 报告 | `--report`（默认） | 人类可读：格式识别 + 结构化字段 + John 行 + 候选摘要 |
| 字典 | `--wordlist` / `-w` | 仅候选字符串，每行一个，可管道给 `john --wordlist=` |
| John 行 | `--john` / `-j` | john 兼容 hash 行（handler 产出 + 识别出的 hash） |
| JSON | `--json` | 完整结构化结果 |
| 字段 | `--fields` | 仅打印 handler 提取的结构化字段 |

通用选项：`-o/--output FILE` 写入文件；`--limit N` 限制候选条数。

---

## 过滤选项

| 参数 | 作用 |
|------|------|
| `--min-len` / `--max-len` | 候选串长度范围（默认 4 / 4096） |
| `--min-entropy` / `--max-entropy` | 香农熵范围（默认 0 / 8） |
| `--charset STR` | 要求包含的字符集类别：`l`小写 `L`大写 `d`数字 `s`符号（如 `d` 表示须含数字） |
| `--source SRC` | 仅保留指定来源（见下） |
| `--no-utf16` / `--no-utf8` / `--no-base64` / `--no-hex` / `--no-patterns` / `--no-keywords` | 关闭对应提取器 |
| `--no-dedup` | 不去重 |
| `--max-bytes N` | 单文件最多读取字节数（默认 64 MiB） |

**候选来源（source）**：`ascii`、`utf16le`、`utf16be`、`utf8`、`base64`、`hex`、
`pattern`（邮箱/URL/IPv4/MAC/JWT/信用卡/比特币地址等）、`keyword`（password=/token: 等键值）、
`field`（handler 提取的结构化字段）。

---

## 提取引擎

`strx/generic.py` 提供与格式无关的通用提串：

1. **字节级字符串**：ASCII 连续可打印串、UTF-16LE/BE 串、UTF-8 多字节串
   （分块 + 重叠扫描，避免漏掉跨块串）。
2. **编码块**：Base64 串检测 + **解码后再提串**（挖出被编码/混淆的内容，如 JWT）；
   十六进制串检测 + 解码后再提串。
3. **结构化模式**：邮箱、URL、IPv4、MAC、Windows 路径、UUID、JWT、信用卡号、
   比特币/以太坊地址。
4. **关键字上下文**：`password/passwd/pwd/secret/token/api_key/credential/auth/private_key/...`
   等键后面的值。
5. **候选分析**：字符集类别、长度、香农熵、是否像 hash；去重 + 排序。

---

## 格式识别

`strx/signatures.py` 内置约 90 条魔数/文本签名，`strx/detect.py` 做：
头部魔数匹配（支持偏移/掩码/尾部）→ 结构校验（zip 子类型、PE 有效性等）→
扩展名辅助 → 内容弱签名（htpasswd/passwd/SQL dump）。

覆盖类别：压缩包/归档、文档/办公、数据库、可执行/二进制、密钥/凭据、
凭据库/钱包、磁盘加密、图像/媒体/字体、纯文本凭据。

---

## Hash 形态识别与 hashcat 覆盖

除文件格式识别外，`strx/johnfmt.py` 对提取出的字符串做**形态识别**：据正则推断它可能是什么
hash/凭据，并给出对应的 `john --format=` 名与 **hashcat 模式号**。

本模块已对照官方 [hashcat example_hashes](https://hashcat.net/wiki/doku.php?id=example_hashes)
（828 个模式）系统补齐，当前内置 **237 条识别规则**，按可识别性分三类处理：

| 类别 | 处理 | 例 |
|------|------|----|
| **形态可唯一识别** | 逐条收录（独特前缀/结构） | `$2a$`bcrypt、`$6$`sha512crypt、`$keepass$`、`$office$`、`$pdf$`、`$rar5$`、`$bitlocker$`、`$krb5tgs$`、NetNTLMv1/v2、`WPA*`/`SAE*`、JWT `eyJ…`、Fernet `gAAAAA`、`$sshng$`/`$ppk$`/`$pkcs12$`、各钱包/凭据库前缀等 |
| **泛型裸摘要** | 不逐条收录——形态不可区分，由 `raw-md5/raw-sha1/…` + 「32hex 多候选」兜底 | md5/sha1/sha256/sha512 及各类加盐·复合·HMAC 配方（hex 或 hex:盐） |
| **纯文本 / 文件型** | 有意跳过 | Plaintext、BIP39 助记词、LUKS/DMG 整盘（由对应 handler 产出 `$luks$`/`$dmg$` 行，形态规则亦登记以便回认） |

对照结果：828 个官方样例中 **230 个精确命中模式号 + 324 个前缀族识别**（如 Office 2010/2013、
Kerberos 各 etype、TrueCrypt/VeraCrypt 各算法变体共用同一前缀规则，变体模式号在 note 标注），
**268 个泛型裸摘要**（形态不可区分），**6 个纯文本**——独特前缀零遗漏、正则零异常。
对齐过程中还修正了社区常见对照表里的若干错误模式号（如 KeePass 11300→13400、
DPAPI→`$DPAPImk$`/15300、argon2 10300→34000、`{SSHA}`→111、`{SHA}`→101）。

---

## 专属处理器（handler）

识别到格式后，对应 handler 做结构化提串。当前内置 **31 个 handler**：

| 类别 | handler | 能力 |
|------|---------|------|
| 文本凭据 | `unix_passwd` `htpasswd` `sql_dump` `ldif` `text_creds` | 拆字段提取 `user:hash`，产出 john 行 |
| 密钥 | `pem` `openssh` `putty` `gpg` `pkcs12` | 识别 PEM/SSH/PPK/GPG/PKCS#12，提取加密参数 |
| 压缩包 | `zip` `7z` `rar` | ZIP 列内部文件 + **解压内容提串** + 加密条目产出 `$zip2$`/`$pkzip$` 行；7z/RAR 识别 + 加密检测 |
| 文档 | `pdf` `office` `odf` | PDF 解析 `/Encrypt` 产出 `$pdf$` 行；Office(OLE2) 识别加密流 + 元数据；ODF 提取 manifest 加密属性 |
| 数据库 | `sqlite` `generic_db` | SQLite 列表/列/值提取 + hash 识别，产出 john 行 |
| 凭据库 | `keepass` `ansible` `bitwarden` `keychain` `kwallet` `pwsafe` `generic_cred` | KeePass KDBX3/4 产出 `$keepass$` 行；Ansible/Bitwarden/Keychain/KWallet/PWSafe 产出对应行 |
| 磁盘加密 | `truecrypt` `androidbackup` `axcrypt` `dmg` `bitlocker` `luks` | TrueCrypt 整头倾倒（3 算法）、Android Backup 行解析、AxCrypt TLV；**DMG(v1/v2)、BitLocker(口令/恢复)、LUKS1 产出 `$dmg$`/`$bitlocker$`/`$luks$` 行** |

> **关于 john 兼容行**：对格式清晰、已对照 john 源码核实的格式（ZIP/KeePass/Ansible/
> htpasswd/passwd/SQLite hash/RAR5/Office，以及 TrueCrypt/DMG/BitLocker/LUKS），strx 直接
> 产出可用的 john 行。其中磁盘加密四格式采用「合成样本 → 同时运行 john 官方 `*2john.py`
> 与 strx → 输出逐字节对比」的方式验证，并忠实复现了参考脚本的若干行为细节（如
> `luks2john.py` 以循环残留 slot stripes 计算 afsize 的 quirk、`bitlocker2john.py` 的重复
> 打印缺陷与 GUID 块序转换），确保完全兼容。
> 仅对结构极复杂或依赖外部环境的格式（7z/RAR3/GPG 二进制等），strx 做识别 + 关键字段
> 提取并**明确提示**改用 john 自带的对应 `*2john` 工具。

查看内置 handler 与已知格式：

```bash
strx --list-formats
```

---

## 典型工作流示例

### 1. 从压缩包找口令线索
```bash
strx --wordlist archive.zip | sort -u > dict.txt
```
（会列出内部文件名，并解压未加密条目提取其中的口令/密钥字符串）

### 2. 提取系统凭据文件喂给 john
```bash
strx --john /etc/shadow > shadow.john
john shadow.john
```

### 3. 从 SQLite / 数据库 dump 提取凭据
```bash
strx --json app.db | jq '.candidates[].value'
```

### 4. 内存转储 / 二进制找敏感串
```bash
strx --min-entropy 2.5 --charset dL memory.bin
```

### 5. 批量扫描取证目录
```bash
strx --recursive ./case_files/ --report > case_report.txt
```

---

## Windows 独立 exe

[Releases](https://github.com/bluemage8/strx/releases) 提供 PyInstaller 构建的
**单文件、免安装** Windows 控制台程序（`strx-vX.Y.Z-win64.exe`）：

- 目标机器**无需 Python**、无任何第三方依赖；
- 内置 UTF-8 控制台适配（自动切 CP65001），中文/Unicode 输出不乱码；
- 用法与 `python -m strx` 完全一致。

从源码自行构建（需要 Python 3.8+ 与 `pip install pyinstaller`）：

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build-win.ps1
# 产物: dist\strx.exe
```

---

## 项目结构

```
strx/
├── __init__.py
├── __main__.py          # python -m strx 入口
├── cli.py               # 命令行 + 编排
├── signatures.py        # 文件格式魔数签名表（~90 条）
├── detect.py            # 格式识别（魔数 + 结构校验 + 扩展名 + 内容）
├── generic.py           # 通用提串引擎（ASCII/UTF16/UTF8/Base64/Hex/模式/关键字）
├── johnfmt.py           # hash 形态识别 → john 格式名/hashcat 模式（237 规则）
└── handlers/
    ├── base.py          # Handler 基类 + 注册机制
    ├── text.py          # passwd/shadow/htpasswd/SQL dump/LDIF
    ├── keys.py          # PEM/SSH/PPK/GPG/PKCS#12
    ├── archives.py      # ZIP/7z/RAR
    ├── documents.py     # PDF/Office/ODF
    ├── databases.py     # SQLite
    ├── credentials.py   # KeePass/Ansible/Bitwarden/Keychain/KWallet/PWSafe
    └── disk.py          # TrueCrypt/AndroidBackup/AxCrypt/DMG/BitLocker/LUKS
packaging/
├── strx-entry.py        # 独立 exe 入口（UTF-8 控制台适配）
└── build-win.ps1        # Windows 单文件 exe 构建脚本
```

---

## 扩展：添加新格式 handler

1. 在 `strx/handlers/` 下新建或编辑模块，继承 `Handler`：

```python
from .base import Handler, HandlerResult, register

@register
class MyHandler(Handler):
    name = "myformat"
    formats = ["myformat"]        # detect() 产出的格式名
    category = "document"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="myformat")
        # 1) 结构化字段
        res.fields["foo"] = "bar"
        # 2) john 兼容行
        res.john_lines.append("user:$myhash$...")
        # 3) 候选串
        self.cand(res, "some-candidate", "field", "detail")
        # 4) 说明
        res.note(res, "解析说明")
        return res
```

2. 在 `strx/handlers/__init__.py` 里加上该模块的导入（触发 `@register`）。
3. （可选）在 `strx/signatures.py` 加魔数签名，让 `detect.py` 能识别。

---

## 局限与说明

- **形态识别是猜测**：同一个 32 位 hex 可能是 md5/ntlm/lm，strx 给出候选列表而非唯一结论。
- **复杂格式的 john 行**：7z/RAR3/GPG 二进制等结构极复杂或依赖外部环境，strx 优先保证
  "识别 + 字段提取 + 提示"，精确 hash 行请用 john 自带 `*2john`。（TrueCrypt/DMG/BitLocker/
  LUKS/RAR5/Office 已移植并与 john 参考实现逐字节对齐，直接产出 john 行。）
- **TrueCrypt/VeraCrypt 无静态魔数**：其卷头无可简单匹配的固定魔数，故 `detect.py` 不自动
  识别；请用 `--format truecrypt`（或 `veracrypt`）强制走 handler。
- **大文件**：默认单文件最多读 64 MiB（`--max-bytes` 可调）。
- **best effort**：strx 定位为"提串/线索发现"工具，产出的候选与 john 行用于**加速**爆破，
  最终验证仍以 john 为准。

---

## 性能与调优

提取器均为正则实现（C 速度），但**每个提取器都是一遍全量扫描**。小文件（文档/密钥/
压缩包/数据库，通常 < 10 MB）毫秒级完成；大文件（磁盘镜像/大型安装包）耗时与读取量成正比。

实测参考（Python 3.11，读取 64 MiB）：

| 文件类型 | 耗时 | 说明 |
|----------|------|------|
| 文档/密钥/凭据库 | < 0.1s | 绝大多数真实目标 |
| ZIP/3mf（含解压内容） | ~0.1-1s | 取决于内部条目 |
| 64 MiB 磁盘镜像/安装包 | ~60-80s | 含 ~16 遍正则扫描 |

**大文件调优手段**（按需跳过昂贵提取器）：

```bash
# 只跑核心字符串提取（ascii/utf8/utf16），跳过 patterns/keywords/hex/base64
strx --no-patterns --no-keywords --no-hex --no-base64 big.iso

# 减小读取量（只扫前 16 MiB）
strx --max-bytes 16777216 big.iso

# 限制输出条数（不减少计算，只减少输出）
strx --limit 1000 big.iso
```

内部已做的优化与去噪：熵/字符集惰性计算、keywords 先 `lower()` 再大小写敏感匹配（快 ~2.4×）、
utf8 多字节锚定 + `isprintable` 门控、hex 扁平正则、ZIP 内容文本相似度过滤、
模式负面字符类排除控制字符、win_path 需盘符后再有分隔符/扩展名（滤除压缩数据噪声）、
移除会灾难性回溯的信用卡正则、sql_dump 识别要求行首 SQL 语句多次出现（避免误判含 SQL 字符串的源码）。

---

## 许可

Copyright (c) 2026 bluemage8。

[GPL-2.0](LICENSE) — strx 的解析逻辑研究并移植自 John the Ripper（GPLv2），依其许可证发布。
另见 [README.zh-CN.md](README.zh-CN.md)（中文文档）。
