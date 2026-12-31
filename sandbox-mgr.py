#!/usr/bin/env -S uv run



import os
from dataclasses import dataclass
from typing import Never


@dataclass(frozen= True)
class SandboxCfg:
    ...


def compile_to_macos_sb(_cfg: SandboxCfg) -> str:
    return '''
(version 1)
(deny default) ; Deny everything
(import "system.sb") ; Some Macos stuff sb = seatbelt

; literal | regex | subpath
(allow process-exec (literal "/Users/sunny/.local/share/claude/versions/2.1.358")) ; Allow to run the current command
; Scratchpad.. Maybe control this too.. Maybe make it a regex of things starting with claude
(allow file* (subpath "/private/tmp/claude-505"))
(allow file* (subpath "/Users/sunny/Misc/claude-cfg/main"))

; I'm curious how claude gets to know the path.
; In any case, claude fails without this
(allow file-read* (literal "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmp.VulxFVwRQO")) 
(allow file-read* (literal "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmp0u96yp8h/mitm-cert.pem"))

(allow network-outbound (remote ip "localhost:8080"))

(allow file-ioctl  ;Otherwise, the terminal gets cooked
    (regex #"^/dev/ttys[0-9]+$"))

; Trying to get it to log in
(allow mach-lookup (global-name "com.apple.SecurityServer"))
; local is only for file paths. global-name is something else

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


(allow file-read* (literal "/Users/sunny/Repos/you-are-my-sunshine/bash_norc")) 

(allow file-read-metadata (subpath "/"))  ; For some realpath thing

(allow file* (subpath "/private/tmp")) 
(allow file* (subpath "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmp.VulxFVwRQO"))
(deny file* (literal "/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmp.VulxFVwRQO/.strict-claude-sb-extra")) 
'''


def exec_cfg(inp: SandboxCfg) -> Never:

    env = {'COLORTERM': 'truecolor', 'HOME': '/Users/sunny', 'LOGNAME': 'sunny', 'PWD': '/Users/sunny/Repos/strict-claude', 'SHELL': '/opt/homebrew/bin/bash', 'TERM': 'xterm-256color', 'USER': 'sunny', 'PATH': '/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'HTTPS_PROXY': 'http://127.0.0.1:8080', 'NODE_EXTRA_CA_CERTS': '/private/var/folders/xh/hvhmy30j1zl74bhzssdxmlj00000gs/T/tmpl0n429cv/mitm-cert.pem', 'CLAUDE_CONFIG_DIR': '/Users/sunny/Misc/claude-cfg/main', 'CLAUDE_CODE_SHELL': '/Users/sunny/Repos/you-are-my-sunshine/bash_norc'}
    os.execvpe(
        "sandbox-exec",
        ["sandbox-exec", "-p", compile_to_macos_sb(inp), "/opt/homebrew/bin/bash"],
        env,
    )



def main():
    cfg = SandboxCfg()
    exec_cfg(cfg)


if __name__ == '__main__':
    main()
