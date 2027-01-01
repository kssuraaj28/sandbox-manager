import shutil
from pathlib import Path

from resolved_path import ResolvedPath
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

_bash_opt = shutil.which('bash')
assert _bash_opt is not None # assert is sus
_bash = (
)

_sb_extra = """
(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))
"""
val: ConfigDict = {
    "bash_curdir": SandboxCfg(
        ResolvedPath(_bash_opt), (), _allows_fs, (), _env, _sb_extra
    )
}
