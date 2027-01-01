#!/usr/bin/env -S uv run
import argparse
import importlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Never, cast

from this_dir import this_dir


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

ConfigDict = dict[str, SandboxCfg]

def get_configs() -> ConfigDict:
    """Loads configurations from the configuration directory.
    python files that don't start with _ are sourced, and are assumed to define a `val` member.
    Audit those files carefully."""

    config_dir = 'configs'
    config_dir_path = this_dir / config_dir

    def modules() -> list[str]:
        ret: list[str] = []
        for p in config_dir_path.glob('*.py'):
            p_st = p.stem
            if p_st.startswith('_'): continue #For sharing configuration
            ret.append(f'{config_dir}.{p_st}')
        return ret

    ret: ConfigDict = {}

    for mod_str in modules():
        mod = importlib.import_module(mod_str)
        mod_cfgs = cast(ConfigDict, mod.val) # TODO: Maybe actually do a runtime check?

        for k, v in mod_cfgs.items():
            if k in ret:
                raise RuntimeError(f"Configuration {k} is repeated in {mod}!")
            ret[k] = v
    return ret

def main():
    cfgs = get_configs()

    parser = argparse.ArgumentParser(description="A sandbox manager for macOS")
    _ = parser.add_argument("cfg", choices=cfgs.keys(), help="The chosen configuration")

    args = parser.parse_args()

    target_cfg = cast(str,args.cfg)
    assert target_cfg in cfgs
    exec_cfg(cfgs[target_cfg])

# TODO prevent access to this folder on ths machine?

if __name__ == '__main__':
    main()

# Notes:
# Looks like the process can still cd probe directory structure (TODO: Is there a setting that disallows this?)
# When a binary is symlinked, you need to give it read access
