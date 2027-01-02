"""Negative control: build edited copies of harness/artifacts and print the size of L1Map<Address, Address>::from_unique_rows.

Usage: python3 control.py <scratch dir>. Each variant changes one source detail; node FDE 0x1506c80 is 447 bytes.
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
ROOT = HERE.parents[2]
VARIANTS = {
    'packet': [],
    'windows-2-scan': [('l/src/lib.rs', 'if rows.array_windows().any(|[a, b]| a.0 == b.0) {', 'if rows.windows(2).any(|w| w[0].0 == w[1].0) {')],
}
out = Path(sys.argv[1])
for name, edits in VARIANTS.items():
    d = out / name
    _rmtree_strict(d)
    shutil.copytree(HERE / 'harness', d / 'h')
    toml = d / 'h/artifacts/Cargo.toml'  # vendored crates are named relative to the packet; point them at this checkout
    toml.write_text(toml.read_text().replace('../../../../../', str(ROOT) + '/'))
    for f, a, b in edits:
        p = d / 'h/artifacts' / f
        s = p.read_text()
        assert s.count(a) == 1, (name, f)
        p.write_text(s.replace(a, b))
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--manifest-path', str(d / 'h/artifacts/Cargo.toml'),
                    '--target-dir', str(d / 't'), '-p', 'node_artifacts_bin', '--', '-Csave-temps', '-Csymbol-mangling-version=v0',
                    '-Clinker=true'], check=True, capture_output=True, env=dict(os.environ, CARGO_INCREMENTAL='0'))
    sizes = []
    for o in sorted(glob.glob(str(d / 't/release/deps/node_artifacts_bin-*.rcgu.o'))):
        for l in subprocess.run(['nm', '-S', o], capture_output=True, text=True).stdout.splitlines():
            f = l.split()
            if len(f) == 4 and f[2] in 'Tt' and re.search('node_artifacts18L1Map.*16from_unique_rows', f[3]):
                sizes.append(int(f[1], 16))
    print(name, 'from_unique_rows body', sizes, 'bytes (node FDE 447)')
    shutil.rmtree(d)
