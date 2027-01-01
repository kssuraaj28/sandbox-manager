from pathlib import Path

from resolved_path import ResolvedPath, resolved_binpath
from sandbox_mgr import (
    ConfigDict,
    Env,
    FsAllowRule,
    SandboxCfg,
)

_env : Env = {
    "USER": "passthrough",
    "COLORTERM": "passthrough",
    "HOME": "passthrough",
    "LOGNAME": "passthrough",
    "TERM": "passthrough",
}

_allows_fs = (
    FsAllowRule(ResolvedPath(Path.cwd()), "read-write", "subpath"),
    FsAllowRule(ResolvedPath('/'), "read", "subpath"),
)

_sb_extra = """
(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))
"""
val: ConfigDict = {
    "bash_curdir": SandboxCfg(
        resolved_binpath('bash'), (), _allows_fs, (), _env, _sb_extra
    )
}
