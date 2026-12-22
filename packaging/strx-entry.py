"""Standalone-exe entry point (used by PyInstaller; see build-win.ps1).

On Windows the console may run a legacy code page (e.g. GBK/936), which
makes printing UTF-8/Chinese/Unicode output crash or mojibake. This wrapper
switches the console to CP65001 (UTF-8) and reconfigures the std streams
before delegating to strx.cli.main().
"""
import sys


def _setup_windows_console() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)
        kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None:
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


_setup_windows_console()

from strx.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
