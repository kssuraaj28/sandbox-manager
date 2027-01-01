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
    

@dataclass(frozen= True)
class SandboxCfg:
    cmd_path : ResolvedPath
    cmd_args : tuple[str,...] # TODO, maybe allow more args later (allow_extra args or something) (command line invokation)
    fs_allowed : tuple[FsAllowRule,...]
    net_allowed : tuple[NetworkAllowRule,...]
    env : dict[str,str]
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
        ports = cfg.net_allowed
        return '(allow network-outbound (remote ip "localhost:8080"))'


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



def exec_cfg(inp: SandboxCfg) -> Never:
    os.execvpe(
        "sandbox-exec",
        [
            "sandbox-exec",
            "-p",
            compile_to_macos_sb(inp),
            inp.cmd_path.shlex_quote(),
            *inp.cmd_args
        ],
        inp.env,
    )

# TODO
# - A whole bunch of file-read things for bin
# - env vars. The point is saner defaults. Ideally, also, those sane defaults should make sense
# Maybe the first version need not have
# Also, processes seem to be able to probe the existence of directories. (cd xxx might fail or succeed) 
    # Can we prevent this? or is it something we're stuck with?


def main():
    env = {
        #"COLORTERM": "truecolor",
        #"HOME": "/Users/sunny",
        #"LOGNAME": "sunny",
        # "TERM": "xterm-256color",
        "USER": "sunny",
        # "PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",

        
        "HTTPS_PROXY": "http://127.0.0.1:8080",
        "NODE_EXTRA_CA_CERTS": "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmpl0n429cv/mitm-cert.pem",
        "CLAUDE_CONFIG_DIR": "/Users/sunny/Misc/claude-cfg/main",
        "CLAUDE_CODE_SHELL": "/Users/sunny/Repos/you-are-my-sunshine/bash_norc",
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
