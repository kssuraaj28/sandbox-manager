#!/usr/bin/env -S uv run
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Never


@dataclass(frozen=True)
class ResolvedPath:
    content: Path
    def __init__(self, path: str | Path):
        object.__setattr__(self, "content", Path(path).resolve())

    def shlex_quote(self) -> str:
        import shlex
        return shlex.quote(str(self.content))

@dataclass(frozen=True)
class FsAllowRule:
    path: ResolvedPath
    perm: Literal['read', 'read-write']
    matching: Literal['exact', 'subpath'] # Bad name

NetworkAllowRule = tuple[Literal["local_port"], int]



# You can either pass through or override with something else 
EnvVal = Literal["passthrough"] | tuple[Literal["override"], str] | tuple[Literal["new"],str]
Env = dict[str, EnvVal]


@dataclass(frozen= True)
class SandboxCfg:
    cmd_path : ResolvedPath
    cmd_args : tuple[str,...] # TODO, maybe allow more args later (allow_extra args or something) (command line invokation)
    fs_allowed : tuple[FsAllowRule,...]
    net_allowed : tuple[NetworkAllowRule,...]
    env : dict[str,EnvVal]
    macos_sb_escape: str # Sometime, you just need to allow some weird thing

def compile_to_macos_sb(cfg: SandboxCfg) -> str:

    def fs_allow_str():
        allowed_sb_lst :list [str]= []
        for x in cfg.fs_allowed:
            rw = 'file-read*' if x.perm == 'read' else 'file*'
            match = 'literal' if x.matching == "exact" else 'subpath'
            allowed_sb_lst.append(f'(allow {rw} ({match} "{x.path.shlex_quote()}"))')
        return '\n'.join(allowed_sb_lst)

    def network_allow_str():
        allowed = cfg.net_allowed
        net_allow_lst : list[str] = []
        for i in allowed:
            match i:
                case ('local_port', port):
                    net_allow_lst.append(f'(allow network-outbound (remote ip "localhost:{port}"))')
        return '\n'.join(net_allow_lst)


    ret = ''
    ret += '(version 1)\n' 
    ret += '(deny default)\n'  # deny everything to start
    ret += '(import "system.sb")\n'  # some sane macos allow things. sb = seatbelt

    # I don't care about fork bombs for now
    ret += '(allow process-fork)\n' 
    ret += '(allow process-exec)\n' 

    ret += fs_allow_str() + '\n'
    ret += network_allow_str() + '\n'

    ret += cfg.macos_sb_escape + '\n'

    return ret



def compile_to_env(inp: SandboxCfg) -> dict[str,str]:
    ret : dict[str,str] = {}

    for k, val in inp.env.items():
        match val:
            case "passthrough":
                os_val =  os.environ.get(k)
                if os_val is None:
                    raise RuntimeError(f'{val} requires {k} to be set in the environment')
                ret[k] = os_val

            case ("override", str):
                os_val =  os.environ.get(k)
                if os_val is None:
                    raise RuntimeError(f'{val} requires {k} to be set in the environment')
                ret[k] = str

            case ("new", str):
                os_val =  os.environ.get(k)
                if os_val is not None:
                    raise RuntimeError(f'{val} requires {k} to be unset in the environment')
                ret[k] = str
    return ret

def exec_cfg(inp: SandboxCfg) -> Never:
    env =  compile_to_env(inp) # TODO: internal
    os.execvpe(
        "sandbox-exec",
        [
            "sandbox-exec",
            "-p",
            compile_to_macos_sb(inp),
            inp.cmd_path.shlex_quote(),
            *inp.cmd_args
        ],
        env,
    )

# TODO
# - A whole bunch of file-read things for bin
# - env vars. The point is saner defaults. Ideally, also, those sane defaults should make sense
# Maybe the first version need not have
# Also, processes seem to be able to probe the existence of directories. (cd xxx might fail or succeed) 
    # Can we prevent this? or is it something we're stuck with?


def main():
    env : Env = {
        # "COLORTERM": "truecolor",
        # "HOME": "/Users/sunny",
        # "LOGNAME": "sunny",
        # "TERM": "xterm-256color",
        "USER": "passthrough",
        # "PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",

        
        "CLAUDE_CONFIG_DIR": "passthrough",
        "HTTPS_PROXY": ("new","http://127.0.0.1:8080"),
        "NODE_EXTRA_CA_CERTS": ("new", "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmpl0n429cv/mitm-cert.pem"),

        "CLAUDE_CODE_SHELL": ("new", "/Users/sunny/Repos/you-are-my-sunshine/bash_norc"),
    }

#TODO: remove these
    sb_hatch = '''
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

    allows_fs = (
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

    allows_net: tuple[NetworkAllowRule, ...] = (("local_port", 8080),)


    tmp = (ResolvedPath("/Users/sunny/.local/share/claude/versions/2.1.358"),
        ("-p", "hello"))

    tmp = (ResolvedPath("/Users/sunny/.local/bin/claude"),
        ("-p", "hello"))

    tmp = (
        ResolvedPath("/opt/homebrew/bin/bash"),
        ("--norc", "--noprofile"),
    )

    cfg = SandboxCfg(
        *tmp,
        allows_fs,
        allows_net,
        env,
        sb_hatch,
    )

    exec_cfg(cfg)


if __name__ == '__main__':
    main()

# Notes:
# Looks like the process can still cd probe directory structure (TODO: Is there a setting that disallows this?)
# When a binary is symlinked, you need to give it read access
