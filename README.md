# A sandbox-exec manager for macOS
A sane-default manager for macOS.

- The user is meant to add their own python configuration scripts to `configs`
  (which is gitignored).
- Take a look at `configs/sample.py` for the configuration for a simple
  sandboxed shell. 
- `configs/claude.py` has a configuration that sandboxes claude. It requires
  some setup, like setting up an mitm proxy, etc.

Executing `./sandbox_mgr.py` will show you your installed configurations.
Executing `./sandbox_mgr.py bash_curdir` will launch a configuration exposed in
`sample.py`

## An example extension
Suppose you wanted to have claude run `lean`. Add something like the following to `configs/claude_lean.py`:

```
from dataclasses import replace
from pathlib import Path

from resolved_path import ResolvedPath
from sandbox_mgr import FsAllowRule

from . import claude

def _main():
    cfg = claude.val["claude"]
    allowed_fs = cfg.fs_allowed
    allowed_fs += (
        FsAllowRule(ResolvedPath(Path.home() / ".elan"), "read-write", "subpath"),
        FsAllowRule(ResolvedPath(Path.home() / ".gitconfig"), "read", "subpath"),
        FsAllowRule(ResolvedPath("/private/etc/ssl"), "read", "subpath"),
    )

    return replace(cfg, fs_allowed=allowed_fs) #immutable dataclasses

val = {'claude-lean' : _main()}

```

Then `sandbox_mgr.py claude-lean` will launch claude with `lean` access.

## TODOs
- Make it cross-platform (e.g., using `bubblewrap` on Linux).
- Allow a mode where claude  can set itself up. Also allow clipboard support
- Add codex. The challenge there is that codex itself uses seatbelt. So it needs to be started with that disabled.
