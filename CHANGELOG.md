# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-22

Bug-fix release, found by testing against 40+ real-world samples pulled from
public GitHub fixture repositories (KeePass, Bitwarden, Ansible, PDF/Office,
SSH/PEM/PPK, RAR/7z/ZIP, SQL dumps, MS Access).

### Fixed
- **Ansible Vault** — vault files were not auto-detected (the handler existed but
  no signature ever triggered it), and the emitted john line double-hex-encoded
  the salt / ciphertext / checksum. Now detected via a `$ANSIBLE_VAULT` content
  check, and the line is **byte-identical** to John the Ripper's `ansible2john.py`.
- **SQL dumps** — recognizable hashes (bcrypt / crypt / …) embedded in
  `INSERT … VALUES` rows are now extracted and emitted as john lines. Previously
  those rows were skipped because they do not contain a `password` keyword.
- **Bitwarden** — encrypted exports are now detected. Modern `passwordProtected`
  exports have their KDF parameters (salt / kdfType / iterations / memory /
  parallelism / iv / blob length) extracted. No john line is produced for the
  modern format because the whole-vault blob exceeds the `$bitwarden$` format's
  fixed capacity; this is reported explicitly instead of emitting a wrong line.
- **MS Access (.accdb)** — the `Standard ACE DB` signature offset was wrong
  (0 instead of 4), so accdb files were misdetected as TrueType fonts.

### Added
- Standalone Windows exe is now built and released automatically by GitHub
  Actions on tag push (`.github/workflows/build-release.yml`).

## [0.1.0] - 2026-12-22

Initial release.

### Added
- Pure-Python (stdlib-only) format-aware string/hash extraction: ~90 magic
  signatures, 31 format handlers, and a generic ASCII / UTF-16 / UTF-8 / Base64 /
  Hex / pattern / keyword extraction engine.
- john-compatible hash line output. ZIP / KeePass / Ansible / htpasswd / passwd /
  SQLite hashes / RAR5 / Office, plus TrueCrypt / DMG / BitLocker / LUKS ports
  aligned byte-for-byte with john's official `*2john.py` reference scripts.
- 237 hash-shape identification rules mapped to john format names and hashcat
  mode numbers, aligned with hashcat's 828 official example hashes.
- Standalone Windows exe build (PyInstaller onefile, `packaging/build-win.ps1`).
- Bilingual docs (English / 中文). GPLv2 (John the Ripper lineage).

[Unreleased]: https://github.com/bluemage8/strx/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/bluemage8/strx/releases/tag/v0.1.1
[0.1.0]: https://github.com/bluemage8/strx/releases/tag/v0.1.0
