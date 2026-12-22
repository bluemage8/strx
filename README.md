# strx — unified string/hash extractor for any file

**English | [中文](README.zh-CN.md)**

**strx** (string extractor) takes the format-aware extraction logic found across the many
`*2john` tools and `*_fmt` format modules of [John the Ripper](https://github.com/openwall/john)
(jumbo) and merges it into a single **format-agnostic entry point**:

```
any file → format detection → generic extraction (ASCII / UTF-16 / UTF-8 / Base64 / Hex /
                              patterns / keywords)
                            → per-format structured handlers (john-compatible hash lines + fields)
```

Whether the target is an archive, PDF, Office document, SQLite database, key file, credential
store, disk image — or a memory dump, a base64 blob, or a binary executable — `strx` produces a
unified candidate-string output and, where possible, hash lines you can feed directly to
John the Ripper.

- **Zero dependencies**: pure Python 3.8+ standard library; a **standalone Windows exe**
  (nothing to install) is also provided — see below.
- **31 format handlers**, ~90 magic/text signatures, and **237 hash-shape identification rules**
  (systematically aligned with hashcat's official 828 example hashes).

---

## Table of Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Output modes](#output-modes)
- [Filtering options](#filtering-options)
- [Extraction engine](#extraction-engine)
- [Format detection](#format-detection)
- [Hash-shape identification & hashcat coverage](#hash-shape-identification--hashcat-coverage)
- [Format handlers](#format-handlers)
- [Typical workflows](#typical-workflows)
- [Standalone Windows exe](#standalone-windows-exe)
- [Project layout](#project-layout)
- [Extending: adding a new handler](#extending-adding-a-new-handler)
- [Limitations](#limitations)
- [Performance & tuning](#performance--tuning)
- [License](#license)

---

## Install

**Option 1: standalone Windows exe (recommended — no Python required)**

Download `strx-vX.Y.Z-win64.exe` from
[Releases](https://github.com/bluemage8/strx/releases) and run it:

```powershell
.\strx-v0.1.1-win64.exe secret.zip
```

**Option 2: pip (any platform, Python 3.8+)**

```bash
pip install git+https://github.com/bluemage8/strx.git
strx secret.zip          # provides the `strx` console command
```

**Option 3: run from source (no installation)**

```bash
python -m strx <file> [options]    # from the repository root
```

Optional enhancement: install `olefile` to enable deep MS Office (OLE2) parsing (not required):

```bash
pip install olefile        # or: pip install "strx[office]"
```

---

## Quick start

```bash
# Report mode (default): format detection + extraction summary
strx secret.zip

# Export candidate strings only (one per line — pipe straight into john as a wordlist)
strx --wordlist secret.zip > candidates.txt
john --wordlist=candidates.txt hash.txt

# Emit john-compatible hash lines (from format handlers / hash identification)
strx --john etc_passwd

# Structured JSON (for downstream processing)
strx --json --output result.json document.pdf

# Only the structured fields extracted by handlers
strx --fields keepass.kdbx

# Recursively scan a whole directory
strx --recursive ./evidence/

# Filter: min length 6, min entropy 2.5, must contain a digit
strx --min-len 6 --min-entropy 2.5 --charset d binary.bin
```

(When running from source, replace `strx` with `python -m strx`.)

---

## Output modes

| Mode | Flag | Description |
|------|------|-------------|
| Report | `--report` (default) | Human-readable: format detection + structured fields + John lines + candidate summary |
| Wordlist | `--wordlist` / `-w` | Candidate strings only, one per line — pipe into `john --wordlist=` |
| John lines | `--john` / `-j` | john-compatible hash lines (handler output + identified hashes) |
| JSON | `--json` | Full structured result |
| Fields | `--fields` | Only the structured fields extracted by handlers |

Common options: `-o/--output FILE` to write to a file; `--limit N` to cap the number of candidates.

---

## Filtering options

| Flag | Effect |
|------|--------|
| `--min-len` / `--max-len` | Candidate length range (default 4 / 4096) |
| `--min-entropy` / `--max-entropy` | Shannon entropy range (default 0 / 8) |
| `--charset STR` | Required character classes: `l`owercase `L`ppercase `d`igits `s`ymbols (e.g. `d` = must contain a digit) |
| `--source SRC` | Keep only candidates from the given source (see below) |
| `--no-utf16` / `--no-utf8` / `--no-base64` / `--no-hex` / `--no-patterns` / `--no-keywords` | Disable the corresponding extractor |
| `--no-dedup` | Do not deduplicate |
| `--max-bytes N` | Max bytes read per file (default 64 MiB) |

**Candidate sources**: `ascii`, `utf16le`, `utf16be`, `utf8`, `base64`, `hex`,
`pattern` (email/URL/IPv4/MAC/Windows path/UUID/JWT/credit card/BTC-ETH address),
`keyword` (values after keys like `password=` / `token:`),
`field` (structured fields extracted by handlers).

---

## Extraction engine

`strx/generic.py` provides format-agnostic extraction:

1. **Byte-level strings**: runs of printable ASCII, UTF-16LE/BE strings, multi-byte UTF-8
   strings (chunked + overlapping scans so nothing is missed across chunk boundaries).
2. **Encoded blocks**: Base64 detection + **decode-then-extract** (digs out encoded/obfuscated
   content such as JWTs); hex detection + decode-then-extract.
3. **Structured patterns**: emails, URLs, IPv4, MAC, Windows paths, UUIDs, JWTs, credit card
   numbers, Bitcoin/Ethereum addresses.
4. **Keyword context**: values following keys such as
   `password/passwd/pwd/secret/token/api_key/credential/auth/private_key/...`.
5. **Candidate analysis**: character classes, length, Shannon entropy, hash-likeness;
   dedup + sorting.

---

## Format detection

`strx/signatures.py` carries ~90 magic/text signatures; `strx/detect.py` performs:
header magic matching (with offset/mask/tail support) → structural validation (zip subtypes,
PE validity, …) → extension hints → weak content signatures (htpasswd/passwd/SQL dumps).

Covered categories: archives, documents/office, databases, executables/binaries,
keys/credentials, credential stores/wallets, disk encryption, images/media/fonts,
plaintext credentials.

---

## Hash-shape identification & hashcat coverage

Beyond file-format detection, `strx/johnfmt.py` performs **shape identification** on extracted
strings: regexes infer what hash/credential a string might be, and report the corresponding
`john --format=` name and **hashcat mode number**.

The rule set has been systematically aligned with hashcat's official
[example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes) (828 modes). It now
contains **237 identification rules**, handled in three tiers:

| Tier | Handling | Examples |
|------|----------|----------|
| **Uniquely identifiable by shape** | One rule each (distinctive prefix/structure) | `$2a$` bcrypt, `$6$` sha512crypt, `$keepass$`, `$office$`, `$pdf$`, `$rar5$`, `$bitlocker$`, `$krb5tgs$`, NetNTLMv1/v2, `WPA*`/`SAE*`, JWT `eyJ…`, Fernet `gAAAAA`, `$sshng$`/`$ppk$`/`$pkcs12$`, dozens of wallet/credential-store prefixes, … |
| **Generic raw digests** | Not enumerated — shapes are indistinguishable; covered by `raw-md5/raw-sha1/…` + the "32-hex, multiple candidates" hint | md5/sha1/sha256/sha512 and the many salted/composite/HMAC recipes (bare hex or hex:salt) |
| **Plaintext / file-based** | Intentionally skipped | Plaintext, BIP39 mnemonics, whole-disk LUKS/DMG (handled by the corresponding handlers, which emit `$luks$`/`$dmg$` lines that the shape rules also recognize) |

Alignment result: of the 828 official examples, **230 hit their exact mode number and 324 are
recognized by prefix family** (e.g. Office 2010/2013, every Kerberos etype, and the
TrueCrypt/VeraCrypt algorithm variants share one prefix rule each, with variant mode numbers
noted); **268 are generic raw digests** (shape-indistinguishable) and **6 are plaintext** —
zero missed distinctive prefixes, zero regex errors. While aligning, several commonly
mis-cited mode numbers were corrected (e.g. KeePass 11300→13400, DPAPI→`$DPAPImk$`/15300,
argon2 10300→34000, `{SSHA}`→111, `{SHA}`→101).

---

## Format handlers

Once a format is detected, the matching handler performs structured extraction. There are
currently **31 handlers**:

| Category | Handlers | Capabilities |
|----------|----------|--------------|
| Text credentials | `unix_passwd` `htpasswd` `sql_dump` `ldif` `text_creds` | Field splitting for `user:hash`, emits john lines |
| Keys | `pem` `openssh` `putty` `gpg` `pkcs12` | PEM/SSH/PPK/GPG/PKCS#12 detection, encryption parameters |
| Archives | `zip` `7z` `rar` | ZIP lists inner files + **extracts and scans contents**; encrypted entries emit `$zip2$`/`$pkzip$` lines; 7z/RAR detection + encryption hints |
| Documents | `pdf` `office` `odf` | PDF `/Encrypt` parsing emits `$pdf$` lines; Office (OLE2) encrypted-stream detection + metadata; ODF manifest crypto attributes |
| Databases | `sqlite` `generic_db` | SQLite table/column/value extraction + hash identification, emits john lines |
| Credential stores | `keepass` `ansible` `bitwarden` `keychain` `kwallet` `pwsafe` `generic_cred` | KeePass KDBX3/4 emits `$keepass$` lines; Ansible/Bitwarden/Keychain/KWallet/PWSafe emit their respective lines |
| Disk encryption | `truecrypt` `androidbackup` `axcrypt` `dmg` `bitlocker` `luks` | TrueCrypt full-header dump (3 algorithms), Android Backup line parsing, AxCrypt TLV; **DMG (v1/v2), BitLocker (password/recovery) and LUKS1 emit `$dmg$`/`$bitlocker$`/`$luks$` lines** |

> **On john-compatible lines**: for formats whose structure is clear and has been checked
> against john's source (ZIP/KeePass/Ansible/htpasswd/passwd/SQLite hashes/RAR5/Office, plus
> TrueCrypt/DMG/BitLocker/LUKS), strx emits ready-to-use john lines directly. The four disk
> encryption formats were validated by "synthetic sample → run john's official `*2john.py`
> and strx side by side → compare byte-for-byte", faithfully reproducing several behavioral
> details of the reference scripts (e.g. `luks2john.py`'s stale-slot-stripes quirk when
> computing afsize, and `bitlocker2john.py`'s duplicate-print behavior and GUID block-order
> conversion) to guarantee full compatibility.
> For formats that are structurally very complex or depend on external tooling (7z/RAR3/GPG
> binaries), strx focuses on detection + key-field extraction and **explicitly points you to
> john's own `*2john` tool**.

List the built-in handlers and known formats:

```bash
strx --list-formats
```

---

## Typical workflows

### 1. Hunt for password clues in an archive
```bash
strx --wordlist archive.zip | sort -u > dict.txt
```
(Lists inner file names and extracts password/key strings from unencrypted entries.)

### 2. Feed system credential files to john
```bash
strx --john /etc/shadow > shadow.john
john shadow.john
```

### 3. Extract credentials from SQLite / database dumps
```bash
strx --json app.db | jq '.candidates[].value'
```

### 4. Find sensitive strings in memory dumps / binaries
```bash
strx --min-entropy 2.5 --charset dL memory.bin
```

### 5. Batch-scan a forensics directory
```bash
strx --recursive ./case_files/ --report > case_report.txt
```

---

## Standalone Windows exe

[Releases](https://github.com/bluemage8/strx/releases) provide a PyInstaller-built
**single-file, install-free** Windows console program (`strx-vX.Y.Z-win64.exe`):

- The target machine needs **no Python** and no third-party dependencies;
- Built-in UTF-8 console handling (switches to CP65001) so Chinese/Unicode output renders
  correctly;
- Usage is identical to `python -m strx`.

Build it yourself from source (requires Python 3.8+ and `pip install pyinstaller`):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build-win.ps1
# output: dist\strx.exe
```

---

## Project layout

```
strx/
├── __init__.py
├── __main__.py          # python -m strx entry
├── cli.py               # command line + orchestration
├── signatures.py        # file-format magic/text signatures (~90)
├── detect.py            # format detection (magic + structure + extension + content)
├── generic.py           # generic extraction engine (ASCII/UTF16/UTF8/Base64/Hex/patterns/keywords)
├── johnfmt.py           # hash-shape identification → john format / hashcat mode (237 rules)
└── handlers/
    ├── base.py          # Handler base class + registry
    ├── text.py          # passwd/shadow/htpasswd/SQL dump/LDIF
    ├── keys.py          # PEM/SSH/PPK/GPG/PKCS#12
    ├── archives.py      # ZIP/7z/RAR
    ├── documents.py     # PDF/Office/ODF
    ├── databases.py     # SQLite
    ├── credentials.py   # KeePass/Ansible/Bitwarden/Keychain/KWallet/PWSafe
    └── disk.py          # TrueCrypt/AndroidBackup/AxCrypt/DMG/BitLocker/LUKS
packaging/
├── strx-entry.py        # standalone-exe entry (UTF-8 console adaptation)
└── build-win.ps1        # Windows single-file exe build script
```

---

## Extending: adding a new handler

1. Create or edit a module under `strx/handlers/` and subclass `Handler`:

```python
from .base import Handler, HandlerResult, register

@register
class MyHandler(Handler):
    name = "myformat"
    formats = ["myformat"]        # format name(s) produced by detect()
    category = "document"

    def extract(self, path, head, data=None) -> HandlerResult:
        res = HandlerResult(handler=self.name, format="myformat")
        # 1) structured fields
        res.fields["foo"] = "bar"
        # 2) john-compatible lines
        res.john_lines.append("user:$myhash$...")
        # 3) candidates
        self.cand(res, "some-candidate", "field", "detail")
        # 4) notes
        res.note(res, "parsing note")
        return res
```

2. Add the module import to `strx/handlers/__init__.py` (this triggers `@register`).
3. (Optional) add a magic signature to `strx/signatures.py` so `detect.py` can find it.

---

## Limitations

- **Shape identification is a guess**: the same 32-hex string could be md5/ntlm/lm; strx
  returns a candidate list, not a single verdict.
- **john lines for complex formats**: 7z/RAR3/GPG binaries are structurally very complex or
  depend on external tooling — strx prioritizes "detect + extract fields + hint"; use john's
  own `*2john` for exact hash lines. (TrueCrypt/DMG/BitLocker/LUKS/RAR5/Office have been
  ported and aligned byte-for-byte with john's reference implementations and emit john lines
  directly.)
- **TrueCrypt/VeraCrypt have no static magic**: their volume headers lack a simple fixed
  magic, so `detect.py` does not auto-detect them; use `--format truecrypt` (or `veracrypt`)
  to force the handler.
- **Large files**: by default at most 64 MiB per file is read (`--max-bytes` to adjust).
- **Best effort**: strx is a "string extraction / clue discovery" tool; its candidates and
  john lines are meant to **accelerate** cracking — john remains the final authority.

---

## Performance & tuning

All extractors are regex-based (C speed), but **each extractor is one full pass** over the data.
Small files (documents/keys/archives/databases, typically < 10 MB) finish in milliseconds;
large files (disk images, big installers) scale with the amount read.

Measured reference (Python 3.11, reading 64 MiB):

| File type | Time | Notes |
|-----------|------|-------|
| Documents/keys/credential stores | < 0.1s | The vast majority of real targets |
| ZIP/3mf (incl. extracted contents) | ~0.1–1s | Depends on inner entries |
| 64 MiB disk image / installer | ~60–80s | ~16 regex passes |

**Tuning for large files** (skip expensive extractors as needed):

```bash
# Core string extraction only (ascii/utf8/utf16); skip patterns/keywords/hex/base64
strx --no-patterns --no-keywords --no-hex --no-base64 big.iso

# Read less (scan only the first 16 MiB)
strx --max-bytes 16777216 big.iso

# Cap output count (does not reduce computation, only output)
strx --limit 1000 big.iso
```

Internal optimizations and noise reduction: lazy entropy/charset computation, keywords
matched case-sensitively after a single `lower()` (~2.4× faster), UTF-8 multi-byte anchoring +
`isprintable` gating, flat hex regexes, text-similarity filtering for ZIP contents, negative
character classes excluding control bytes in patterns, win_path requiring a separator/
extension after the drive letter (filters compressed-data noise), removal of a
catastrophically-backtracking credit-card regex, and sql_dump detection requiring multiple
line-initial SQL statements (avoids false positives on source code containing SQL strings).

---

## License

Copyright (c) 2026 bluemage8.

[GPL-2.0](LICENSE) — strx's parsing logic is studied and ported from John the Ripper (GPLv2)
and is released under the same license. See also [README.zh-CN.md](README.zh-CN.md) (Chinese).
