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
class AllowRule:
    path: ResolvedPath
    perm: Literal['read', 'read-write']
    matching: Literal['exact', 'subpath'] # Bad name
    

@dataclass(frozen= True)
class SandboxCfg:
    cmd_path : ResolvedPath
    cmd_args : tuple[str,...] # TODO, maybe allow more args later (allow_extra args or something) (command line invokation)
    allowed : tuple[AllowRule,...]
    env : dict[str,str]
    macos_sb_escape: str # Sometime, you just need to allow some weird thing

def compile_to_macos_sb(cfg: SandboxCfg) -> str:
    cwd = ResolvedPath(Path.cwd())

    allowed_sb_lst :list [str]= []
    for x in cfg.allowed:
        rw = 'file-read*' if x.perm == 'read' else 'file*'
        match = x.matching
        allowed_sb_lst.append(f'(allow {rw} ({match} "{x.path.shlex_quote()}"))')

    allowed_sb= '\n'.join(allowed_sb_lst)

    # TODO: Handle the current also with this cwd thing
    return f'''
(version 1)
(deny default) ; Deny everything
(import "system.sb") ; Some Macos stuff sb = seatbelt

 ; I don't care about fork bombs for now.. (In the future, we could restrict maybe)
(allow process-fork)
(allow process-exec)

(allow file-read* (literal "{cwd.shlex_quote()}"))  ;

{allowed_sb}

{cfg.macos_sb_escape}
'''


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
(allow network-outbound (remote ip "localhost:8080"))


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

    allows = (
        AllowRule(ResolvedPath("/opt/homebrew"), "read", "subpath"),
        AllowRule(ResolvedPath("/opt/homebrew/bin"), "read", "subpath"),
        AllowRule(ResolvedPath("/opt/homebrew/sbin"), "read", "subpath"),
        AllowRule(ResolvedPath("/usr/local/bin"), "read", "subpath"),
        AllowRule(ResolvedPath("/usr/bin"), "read", "subpath"),
        AllowRule(ResolvedPath("/bin"), "read", "subpath"),
        AllowRule(ResolvedPath("/usr/sbin"), "read", "subpath"),
        AllowRule(ResolvedPath("/sbin"), "read", "subpath"),
    )

    cfg = SandboxCfg(
        ResolvedPath("/Users/sunny/.local/share/claude/versions/2.1.358"),
        ("-p", "hello"),
        allows,
        env,
        sb_hatch,
    )

    cfg = SandboxCfg(
        ResolvedPath("/opt/homebrew/bin/bash"),
        ("--norc", "--noprofile"),
        allows,
        env,
        sb_hatch,
    )
    exec_cfg(cfg)


if __name__ == '__main__':
    main()
