"""
strx — 统一文件提串工具（unified file string/hash extractor）。

灵感与解析逻辑参考 John the Ripper (openwall/john) 的各 *2john 工具与
*_fmt 格式模块，将其"按格式提串"的能力合并为一个与格式无关的统一入口：

    任意文件  →  格式识别  →  通用提串(ASCII/UTF16/UTF8/Base64/Hex/模式/关键字)
                             →  格式专属结构化提串(handler，产出 john 兼容行)

对外主入口见 cli.main()。
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
