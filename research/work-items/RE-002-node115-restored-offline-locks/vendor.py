#!/usr/bin/env python3
"""Check three published packages and that no first-party #115 lock needs a registry.

Without options it works offline from packages.tsv. `--archives DIR` also compares
every file with the published .crate archives; `--write --archives DIR` rewrites
packages.tsv from the archives.

The packages are byte-identical to the published ones, except that tokio 1.44.2
loses its `backtrace` dependency. Cargo compiles it only under cfg(tokio_taskdump).
"""
import argparse
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tomllib

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TABLE = PACKET / 'packages.tsv'
PLACES = {
    'rustc-hash-2.1.1': 'src/node115-base/vendor',
    'tracing-0.1.41': 'src/node115-base/vendor',
    'tokio-1.44.2': 'src/node115-evm-rpc-expensive-call-limiter/vendor',
}
TRIMMED = 'tokio-1.44.2'
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MULTIPLIERS = {'1': 0x517cc1b727220a95, '2': 0xf1357aea2e62a9c5}  # the 64-bit constant of rustc-hash 1.x and 2.x
GATE = 'cfg(tokio_taskdump)'
spec = importlib.util.spec_from_file_location(
    'net_utils_vendor', ROOT / 'research/work-items/RE-012-node115-net-utils-offline-lock/vendor.py')
net = importlib.util.module_from_spec(spec)
spec.loader.exec_module(net)


def trim(text):
    """Remove the one dependency table that GATE guards and nothing else."""
    header = f'[target."{GATE}".dependencies.backtrace]\n'
    if text.count(header) != 1:
        raise ValueError('tokio: backtrace table not found')
    start = text.index(header)
    result = text[:start] + text[text.index('\n[', start) + 1:]
    want = tomllib.loads(text)
    del want['target'][GATE]
    if tomllib.loads(result) != want:
        raise ValueError('tokio: trimming changed something else')
    return result


def published(path, name, version):
    net.TRIM = {}
    files = net.read_archive(path, name, version)
    if f'{name}-{version}' == TRIMMED:
        files['Cargo.toml'] = trim(files['Cargo.toml'].decode()).encode()
    return files


def rows():
    net.TABLE = TABLE
    return net.rows()


def external(lock):
    return sorted(f"{p['name']} {p['version']}" for p in tomllib.loads(lock)['package'] if 'source' in p)


def locks():
    """Tracked first-party locks under src/, without those inside vendored packages."""
    names = subprocess.run(['git', 'ls-files', 'src/*Cargo.lock'], cwd=ROOT, capture_output=True, text=True,
                           check=True).stdout.split('\n')
    return [n for n in names if n and 'vendor' not in n.split('/')]


def multipliers(data):
    """How often each rustc-hash multiplier occurs, by major version."""
    return {major: data.count(value.to_bytes(8, 'little')) for major, value in MULTIPLIERS.items()}


def check_hash_version():
    """node115-base must use the rustc-hash generation that #115 contains."""
    data = TARGET.read_bytes()
    if net.sha(data) != TARGET_SHA256:
        raise ValueError('not the #115 executable')
    counts = multipliers(data)
    present = [major for major, count in counts.items() if count]
    lock = tomllib.loads((ROOT / 'src/node115-base/Cargo.lock').read_text())['package']
    locked = [p['version'] for p in lock if p['name'] == 'rustc-hash']
    if len(present) != 1 or [v.split('.')[0] for v in locked] != present:
        raise ValueError(f'rustc-hash {locked} locked, multipliers in #115: {counts}')
    return counts


def verify(archives=None):
    table = rows()
    if [f"{r['name']}-{r['version']}" for r in table] != sorted(PLACES):
        raise ValueError('packages.tsv lists other packages')
    for row in table:
        label = f"{row['name']}-{row['version']}"
        files = net.read_tree(ROOT / PLACES[label] / label)
        net.check(row, files)
        if archives:
            path = archives / f'{label}.crate'
            if net.sha(path.read_bytes()) != row['published_crate_sha256']:
                raise ValueError(f'{label}: other archive')
            if published(path, row['name'], row['version']) != files:
                raise ValueError(f'{label}: files differ from the archive')
    found = {name: external((ROOT / name).read_text()) for name in locks()}
    bad = {name: packages for name, packages in found.items() if packages}
    if bad:
        raise ValueError(f'locks that need a registry: {bad}')
    return len(table), len(found)


def write(archives):
    lines = [net.HEADER]
    for label in sorted(PLACES):
        name, version = re.fullmatch(r'(.+?)-(\d.*)', label).groups()
        path = archives / f'{label}.crate'
        files = published(path, name, version)
        package = tomllib.loads(files['Cargo.toml'].decode())['package']
        lines.append('\t'.join((name, version, package['license'], net.sha(path.read_bytes()), str(len(files)),
                                net.tree_digest(files), 'yes' if label == TRIMMED else 'no')))
    TABLE.write_text('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--archives', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        write(args.archives)
    packages, count = verify(args.archives)
    print(f'{packages} vendored packages match packages.tsv'
          f'{" and their published archives" if args.archives else ""}; '
          f'{count} first-party locks, none needs a registry')
    counts = check_hash_version()
    print(f"rustc-hash multipliers in #115: 1.x {counts['1']} times, 2.x {counts['2']} times")


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError) as error:
        sys.exit(f'vendor: {error}')
