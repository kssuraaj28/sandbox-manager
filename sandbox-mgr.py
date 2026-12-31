#!/usr/bin/env -S uv run
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Never


@dataclass(frozen=True)
class ResolvedPath:
    content: Path
    def __init__(self, path: str | Path):
        object.__setattr__(self, "content", Path(path).resolve())

    def shlex_quote(self) -> str:
        import shlex
        return shlex.quote(str(self.content))

@dataclass(frozen= True)
class SandboxCfg:
    cmd_path : ResolvedPath
    cmd_args : tuple[str,...] # TODO, maybe allow more args later (allow_extra args or something) (command line invokation)
    env : dict[str,str]
    macos_sb_escape: str # Sometime, you just need to allow some weird thing

def compile_to_macos_sb(cfg: SandboxCfg) -> str:
    cwd = ResolvedPath(Path.cwd())
    return f'''
(version 1)
(deny default) ; Deny everything
(import "system.sb") ; Some Macos stuff sb = seatbelt

(allow file-read* (literal "{cwd.shlex_quote()}")) 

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

    sb_hatch = '''
(allow network-outbound (remote ip "localhost:8080"))


(allow process-fork)
(allow process-exec (with no-sandbox) (literal "/usr/bin/security"))


(allow process-exec) ; Need to allow everything
(allow file-read* (subpath "/opt/homebrew"))  ; Makes me a little sad
(allow file-read* (subpath "/opt/homebrew/bin"))
(allow file-read* (subpath "/opt/homebrew/sbin"))
(allow file-read* (subpath "/usr/local/bin"))
(allow file-read* (subpath "/usr/bin"))
(allow file-read* (subpath "/bin"))
(allow file-read* (subpath "/usr/sbin"))
(allow file-read* (subpath "/sbin"))


(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))
; Trying to get it to log in
(allow mach-lookup (global-name "com.apple.SecurityServer"))


; local is only for file paths. global-name is something else
(allow file-read* (literal "/Users/sunny/Repos/you-are-my-sunshine/bash_norc")) 

; (allow file-read-metadata (subpath "/"))  ; For some realpath thing

(allow file* (subpath "/private/tmp")) 
(allow file* (subpath "/private/var/"))
'''
    # TODO: Does sandbox-exec allowing
    cfg = SandboxCfg(
        ResolvedPath("/Users/sunny/.local/share/claude/versions/2.1.358"),
        ("-p", "hello"),
        env,
        sb_hatch,
    )

    cfg = SandboxCfg(
        ResolvedPath("/opt/homebrew/bin/bash"), ("--norc", "--noprofile"), env, sb_hatch
    )
    exec_cfg(cfg)


if __name__ == '__main__':
    main()
