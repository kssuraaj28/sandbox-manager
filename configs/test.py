from pathlib import Path

from resolved_path import ResolvedPath
from sandbox_mgr import (
    ConfigDict,
    Env,
    FsAllowRule,
    NetworkAllowRule,
    SandboxCfg,
)

_env : Env = {
    "USER": "passthrough",
    "CLAUDE_CONFIG_DIR": "passthrough",

    # "COLORTERM": "truecolor",
    # "HOME": "/Users/sunny",
    # "LOGNAME": "sunny",
    # "TERM": "xterm-256color",
    # "PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",

    

    "HTTPS_PROXY": ("new","http://127.0.0.1:8080"),
    "NODE_EXTRA_CA_CERTS": ("new", "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmpl0n429cv/mitm-cert.pem"),

    "CLAUDE_CODE_SHELL": ("new", "/Users/sunny/Repos/you-are-my-sunshine/bash_norc"),
}


_sb_hatch = '''
; local is only for file paths. global-name is something else
(allow file-read* (literal "/Users/sunny/Repos/you-are-my-sunshine/bash_norc")) 


(allow file* (subpath "/private/tmp")) 
(allow file* (subpath "/private/var/"))

(allow process-exec (with no-sandbox) (literal "/usr/bin/security"))

(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))
; Trying to get it to log in
(allow mach-lookup (global-name "com.apple.SecurityServer"))
; (allow file-read-metadata (subpath "/"))  ; For some realpath thing
'''

_allows_fs = (
    FsAllowRule(ResolvedPath(Path.cwd()), "read", "exact"),
    FsAllowRule(ResolvedPath("/opt/homebrew"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/opt/homebrew/bin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/opt/homebrew/sbin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/usr/local/bin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/usr/bin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/bin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/usr/sbin"), "read", "subpath"),
    FsAllowRule(ResolvedPath("/sbin"), "read", "subpath"),
)

_allows_net: tuple[NetworkAllowRule, ...] = (("local_port", 8080),)

_claude = (ResolvedPath("/Users/sunny/.local/share/claude/versions/2.1.358"),
    ("-p", "hello"))

_claude2 = (ResolvedPath("/Users/sunny/.local/bin/claude"),
    ("-p", "hello"))

_bash = (
    ResolvedPath("/opt/homebrew/bin/bash"),
    ("--norc", "--noprofile"),
    )


_mapping = {"claude" : _claude, "claude2": _claude2, "bash" : _bash}

#TODO: When is this initialized?
val: ConfigDict = {
    k: SandboxCfg(*v, _allows_fs, _allows_net, _env, _sb_hatch)
    for k, v in _mapping.items()
}
