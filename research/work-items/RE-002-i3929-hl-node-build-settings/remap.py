#!/usr/bin/env python3
"""Print rustc --remap-path-prefix flags that give hl-node's crates the source paths node #115 records.

  remap.py [--summary]    one flag per line, for CARGO_ENCODED_RUSTFLAGS (see build.sh)

Names come from two places only: the package directories of src/hl-node's locked graph (cargo metadata,
offline) and the source paths in the pinned executable. A vendored package NAME-VERSION maps to
#115's z_vendor/NAME-VERSION when the executable names that directory, else to z_vendor/NAME (cargo vendor
drops the version of the newest copy). A first-party crate maps to CRATE when #115 names CRATE/<file> for at
least one of the crate's own files; the crates are compared by name ('-' as '_', a leading node115 removed).
The flags change file names inside the executable, not its instructions.
"""
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / 'artifacts/node/115/hl-node'
VENDOR = b'/home/ubuntu/hl/code_Mainnet/z_vendor/'


def node_paths():
    data = NODE.read_bytes()
    dirs = {m[1].decode() for m in re.finditer(re.escape(VENDOR) + rb'([A-Za-z0-9_.+-]+)/', data)}
    own = {m[0].decode() for m in re.finditer(rb'(?:base|node|net_utils|l1)/src/[a-z0-9_/]+\.rs', data)}
    return dirs, own


def flags():
    dirs, own = node_paths()
    meta = json.loads(subprocess.run(
        ['cargo', '+1.95.0', 'metadata', '--manifest-path', str(ROOT / 'src/hl-node/Cargo.toml'), '--offline',
         '--locked', '--format-version', '1'], check=True, capture_output=True).stdout)
    out, named = [], 0
    for package in sorted(meta['packages'], key=lambda p: p['manifest_path']):
        where = Path(package['manifest_path']).parent
        if 'vendor' in where.parts:
            full = f"{package['name']}-{package['version']}"
            name = full if full in dirs else package['name']
            named += name in dirs
            out.append((str(where), VENDOR.decode() + name))
            continue
        crate = re.sub(r'^node115_', '', package['name'].replace('-', '_'))
        files = {f'{crate}/{p.relative_to(where)}' for p in sorted((where / 'src').rglob('*.rs'))} if (where / 'src').is_dir() else set()
        if files & own:
            out.append((str(where), crate))
    return out, named, len(dirs)


if __name__ == '__main__':
    found, named, total = flags()
    if '--summary' in sys.argv:
        own = [b for a, b in found if '/' not in b]
        print(f'{len(found) - len(own)} vendored directories, {named} of them named in #115 ({total} there); first-party: {own}')
    else:
        print('\n'.join(f'--remap-path-prefix={a}={b}' for a, b in found))
