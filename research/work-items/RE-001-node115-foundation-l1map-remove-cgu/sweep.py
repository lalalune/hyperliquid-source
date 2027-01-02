#!/usr/bin/env python3
"""Build the probe at several codegen-units values and print the sizes of L1Map::remove and BTreeMap::remove.

usage: sweep.py DIR [N ...]   (DIR is a scratch cargo target directory; N defaults to 1 2 3 4 8 16)
Static only: nothing is executed. Sizes are taken from the post-ThinLTO objects (-Csave-temps).
"""
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def sizes(deps):
    found = {}
    for path in sorted(deps.glob('l1map_operations_cgu3-*.rcgu.o')):
        if 'no-opt' in path.name or 'lto.input' in path.name:
            continue
        out = subprocess.run(['nm', '-S', str(path)], capture_output=True, text=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) != 4 or parts[2] not in 'tT':
                continue
            name = parts[3]
            if re.search(r'6l1_mapINtB4_5L1Map.*6removeB6_\Z', name):
                found.setdefault('L1Map::remove', set()).add(int(parts[1], 16))
            elif re.search(r'5btree3mapINtB6_8BTreeMap.*6removeB', name):
                found.setdefault('BTreeMap::remove', set()).add(int(parts[1], 16))
    return {k: sorted(v) for k, v in sorted(found.items())}


def main():
    target = Path(sys.argv[1]).resolve()
    for n in sys.argv[2:] or ['1', '2', '3', '4', '8', '16']:
        deps = target/'release/deps'
        for old in sorted(deps.glob('l1map_operations_cgu3-*')) if deps.exists() else ():
            old.unlink()
        env = {**os.environ, 'CARGO_TARGET_DIR': str(target), 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': n,
               'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'}
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=HERE, env=env,
                       check=True, capture_output=True)
        print('codegen-units', n, sizes(deps), flush=True)
    print('node115 0x4dddf70 0x4ddf7e0 0x4ddfdc0: 579 bytes each; BTreeMap::remove 0x51d8a70: 601 bytes')


if __name__ == '__main__':
    main()
