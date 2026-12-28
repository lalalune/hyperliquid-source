"""Compile the two array roots against the locked report dependencies."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TCP = HERE.parents[2]/'src/net-utils/src/tcp'


def key():
    parent = (TCP/'asynchronous.rs').read_text(encoding="utf-8")
    child = (TCP/'asynchronous/logs.rs').read_text(encoding="utf-8")
    declaration = '#[repr(transparent)]\nstruct RegistryKey(Key);'
    if parent.count(declaration) != 1:
        raise ValueError('registry representation')
    return declaration+'\n'+child[child.index('impl Serialize for RegistryKey'):child.index('fn traffic_rows')]


def build(messages, out):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = out/'key.rs'
    source.write_text(key(), encoding="utf-8")
    files = [json.loads(line) for line in messages.read_text(encoding="utf-8").splitlines()]
    libs = []
    for name in ('net_utils', 'serde', 'serde_json', 'itoa', 'tikv_jemallocator'):
        unit, = (u for u in files if u['reason'] == 'compiler-artifact' and u['target']['name'] == name)
        if name == 'serde_json' and set(unit['features']) & {'raw_value', 'arbitrary_precision'} != {'raw_value'}:
            raise ValueError('JSON features')
        lib, = (Path(p).resolve() for p in unit['filenames'] if p.endswith('.rlib'))
        if not libs:
            deps = lib.parent
        if lib.parent != deps or not lib.name.startswith('lib'+name+'-'):
            raise ValueError('dependency path')
        libs += ['--extern', name+'='+str(lib)]
    for count in (2, 16):
        dest = out/str(count)
        dest.mkdir()
        args = ['rustc', '+1.95.0', '--crate-type=lib', '--edition=2024', '--emit=obj',
                '--crate-name', 'rows', '-Copt-level=3', '-Crelocation-model=pie',
                '-Coverflow-checks=yes', '-Ccodegen-units='+str(count),
                '-L', 'dependency='+str(deps), '--out-dir', str(dest)]
        subprocess.run(args+libs+[str(HERE/'rows.rs')], check=True,
                       env=dict(os.environ, REPORT_KEY=str(source)))


if __name__ == '__main__':
    build(*map(Path, sys.argv[1:]))
