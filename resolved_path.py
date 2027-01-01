import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ResolvedPath:
    content: Path
    def __init__(self, path: str | Path):
        object.__setattr__(self, "content", Path(path).resolve())

    def shlex_quote(self) -> str:
        import shlex
        return shlex.quote(str(self.content))

def resolved_binpath(inp: str):
    ret = shutil.which(inp)
    if ret is None:
        raise RuntimeError
    return  ResolvedPath(ret)
