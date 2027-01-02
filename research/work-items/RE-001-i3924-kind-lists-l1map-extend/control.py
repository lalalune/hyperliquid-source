"""Negative controls: build edited copies of harness/ and print the size of the L1Map::extend body.

Usage: python3 control.py <scratch dir>. Each variant changes one source detail; node FDEs 0x2cf9c20/0x4d52900 are 602 bytes.
Only compiled objects are read; nothing is executed.
"""
import glob, os, re, shutil, subprocess, sys
from pathlib import Path


def _rmtree_strict(path):
    """rmtree that tolerates a missing path but surfaces real deletion errors."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass

HERE = Path(__file__).resolve().parent
VARIANTS = {
    'packet': [],
    'zip-lists-first': [('src/main.rs', '[Kind::A, Kind::B, Kind::C]\n            .into_iter()\n            .zip(s.lists.iter())\n            .flat_map(|(k, v)|',
                         's.lists.iter()\n            .zip([Kind::A, Kind::B, Kind::C])\n            .flat_map(|(v, k)|')],
    'extend-for-each': [('up/src/lib.rs', 'for (k, v) in iter {\n            self.insert(k, v);\n        }',
                         'iter.into_iter().for_each(move |(k, v)| { self.insert(k, v); });')],
    'value-dead-stub': [('up/src/lib.rs', 'black_box((&*self, &k, &v));', 'black_box((&*self, &k));')],
}
out = Path(sys.argv[1])
for name, edits in VARIANTS.items():
    d = out / name
    _rmtree_strict(d)
    shutil.copytree(HERE / 'harness', d / 'h')
    for f, a, b in edits:
        p = d / 'h' / f
        s = p.read_text()
        assert s.count(a) == 1, (name, f)
        p.write_text(s.replace(a, b))
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--manifest-path', str(d / 'h/Cargo.toml'),
                    '--target-dir', str(d / 't'), '-p', 'kind_lists_extend', '--', '-Csave-temps', '-Csymbol-mangling-version=v0',
                    '-Clinker=true'], check=True, capture_output=True, env=dict(os.environ, CARGO_INCREMENTAL='0'))
    sizes = []
    for o in sorted(glob.glob(str(d / 't/release/deps/kind_lists_extend-*.rcgu.o'))):
        for l in subprocess.run(['nm', '-S', o], capture_output=True, text=True).stdout.splitlines():
            f = l.split()
            if len(f) == 4 and f[2] in 'Tt' and re.search('Extend.*6extend', f[3]):
                sizes.append(int(f[1], 16))
    print(name, 'extend body', sizes, 'bytes (node FDE 602)')
