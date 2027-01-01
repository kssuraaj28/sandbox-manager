from pathlib import Path

from resolved_path import ResolvedPath

root_dir = ResolvedPath(Path(__file__).parent)
config_dir = ResolvedPath(Path(__file__).parent / "configs")
