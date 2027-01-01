import os
from pathlib import Path

from resolved_path import ResolvedPath, resolved_binpath
from sandbox_mgr import (
    ConfigDict,
    Env,
    FsAllowRule,
    NetworkAllowRule,
    SandboxCfg,
)
from this_dir import config_dir

_claude_path = resolved_binpath('claude')
_security_path = resolved_binpath('security')

_claude_things = config_dir.content / '.claude-things'

def __mitm_cert() -> ResolvedPath:
    file_name = 'mitm-cert.pem'
    file = _claude_things/ file_name

    if not file.is_file():
        raise RuntimeError(f"Please run and fetch certificate from http://mitm.it/cert/pem and store in {file}")

    return ResolvedPath(file)
_mitm_cert = __mitm_cert()

def __paths():
    lst = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ]
    return [ResolvedPath(f) for f in lst]
_paths = __paths()


_cfg_env_var='CLAUDE_CONFIG_DIR'

def __claude_cfg_dir() -> ResolvedPath:
    t = os.environ.get(_cfg_env_var)
    if t is None:
        raise RuntimeError
    return ResolvedPath(t)
_claude_cfg_dir = __claude_cfg_dir()

_proxy_port = 8080

_claude_tmp = ResolvedPath(f"/private/tmp/claude-{os.getuid()}")


_bash_noinit = ResolvedPath(config_dir.content / 'bin' / 'bash_noinit')

_env: Env = {
    "USER": "passthrough",
    _cfg_env_var: "passthrough",  # I guess that there are a couple of ways to do this..
    "COLORTERM": "passthrough",
    "HOME": "passthrough",
    "LOGNAME": "passthrough",
    "TERM": "passthrough",
    "PATH": ("override", ":".join(p.shlex_quote() for p in _paths)),
    "HTTPS_PROXY": ("new", f"http://127.0.0.1:{_proxy_port}"),
    "NODE_EXTRA_CA_CERTS": ("new", _mitm_cert.shlex_quote()),
    "CLAUDE_CODE_SHELL": ("new", f"{_bash_noinit.shlex_quote()}"),
}


# TODO: The regex claude thing is for saving the cwd or something
_sb_hatch = f'''
; local is only for file paths. global-name is something else

(allow file* (regex #"^/private/tmp/claude-"))

(allow process-exec (with no-sandbox) (literal "{_security_path.shlex_quote()}"))

(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))
; Trying to get it to log in
(allow mach-lookup (global-name "com.apple.SecurityServer"))
(allow file-read-metadata (subpath "/"))  ; For some reason. Realpath or something
'''
_allows_fs = (
    FsAllowRule(_mitm_cert,"read", "exact"), 
    FsAllowRule(_bash_noinit,"read", "exact"), 

    FsAllowRule(_claude_tmp,"read-write", "subpath"), 
    FsAllowRule(_claude_cfg_dir,"read-write", "subpath"), 

    FsAllowRule(ResolvedPath(Path.cwd()), "read-write", "subpath"), 

    FsAllowRule(ResolvedPath("/opt/homebrew"), "read", "subpath"),

    *(FsAllowRule(x, "read", "subpath") for x in _paths),
)

_allows_net: tuple[NetworkAllowRule, ...] = (("local_port", _proxy_port),)

_mapping = {"claude" : _claude_path, 'claude_bash' : _bash_noinit}

#TODO: When is this initialized?
val: ConfigDict = {
    k: SandboxCfg(v, _allows_fs, _allows_net, _env, _sb_hatch)
    for k, v in _mapping.items()
}
