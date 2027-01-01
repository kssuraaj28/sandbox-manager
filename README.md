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

## TODOs
- Make it cross-platform (e.g., using `bubblewrap` on Linux).
