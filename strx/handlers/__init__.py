"""
handlers — 格式专属处理器。

每个 Handler 针对一类已识别的文件格式，做"结构化提串"：
  - 提取该格式的关键字段（salt、hash、迭代次数、内部文件名、元数据等）
  - 尽量产出 john 兼容行（便于直接爆破）
  - 同时把发现的可疑串并入通用候选

Handler 由 detect.py 的识别结果触发。基类与注册机制见 base.py。

本 __init__ 会自动导入所有 handler 子模块以完成注册，因此无论通过
`import strx.handlers` 还是 `import strx.cli`，注册表都已就绪。
"""

from .base import (
    Handler, HandlerResult, register, get_handler, all_handlers, _instantiate,
)

# 自动导入所有 handler 子模块（触发 @register）
from . import text        # noqa: F401  passwd/shadow/htpasswd/sql_dump/ldif
from . import keys        # noqa: F401  pem/openssh/putty/gpg/pkcs12
from . import archives    # noqa: F401  zip/7z/rar
from . import documents   # noqa: F401  pdf/office/odf
from . import databases   # noqa: F401  sqlite/generic_db
from . import credentials # noqa: F401  keepass/ansible/bitwarden/keychain/...
from . import disk        # noqa: F401  truecrypt/androidbackup/axcrypt/dmg/...

__all__ = [
    "Handler", "HandlerResult", "register", "get_handler", "all_handlers",
    "_instantiate",
]
