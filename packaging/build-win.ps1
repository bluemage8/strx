# build-win.ps1 — build a dependency-free standalone Windows exe of strx.
#
# Prerequisites:
#   Python 3.8+  and  pip install pyinstaller
#
# Usage (from anywhere):
#   powershell -ExecutionPolicy Bypass -File packaging\build-win.ps1
#
# Output: dist\strx.exe  (single file, runs without Python installed)
#
# Note: all handler modules are imported statically by strx/handlers/__init__.py,
# so PyInstaller's dependency analysis picks them up automatically — no
# hidden-imports needed. `olefile` (optional, for deep MS Office parsing) is
# bundled automatically when installed on the build machine.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    python -m PyInstaller --onefile --console --name strx `
        --paths $root `
        --distpath dist --workpath build\pyi --specpath build `
        --noconfirm --clean `
        packaging\strx-entry.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
    Write-Host ""
    Write-Host "Done: $root\dist\strx.exe"
    Write-Host "Smoke test:  dist\strx.exe --list-formats"
}
finally {
    Pop-Location
}
