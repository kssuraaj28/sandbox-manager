from pathlib import Path

from resolved_path import ResolvedPath
from sandbox_mgr import (
    ConfigDict,
    Env,
    FsAllowRule,
    SandboxCfg,
)
from this_dir import config_dir

_env : Env = {
    "USER": "passthrough",
    "COLORTERM": "passthrough",
    "HOME": "passthrough",
    "LOGNAME": "passthrough",
    "TERM": "passthrough",
    "PATH": "passthrough",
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
        ResolvedPath(config_dir.content / "bin/bash_noinit"),
        _allows_fs,
        (),
        _env,
        _sb_extra,  # TODO: Why does resolved_binpath not work?
    )
}
