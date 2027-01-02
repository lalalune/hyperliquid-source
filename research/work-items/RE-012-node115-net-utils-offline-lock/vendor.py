#!/usr/bin/env python3
"""Check the net-utils vendored packages against their published crate archives.

`--verify` (default) checks the committed tree against packages.tsv, offline.
`--archives DIR` also compares every file with the published .crate archives.
`--write --archives DIR` recreates the tree and packages.tsv from the archives.

Every file is byte-identical to the published package except the manifests
listed in TRIM. Those lose only dependency tables that cannot be enabled on
the sole target, x86_64-unknown-linux-gnu, and the feature strings that name a
dropped package. Removing them avoids vendoring code that can never compile.
"""
import argparse, hashlib, io, re, sys, tarfile, tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
VENDOR = ROOT / 'src/net-utils/vendor'
TABLE = PACKET / 'packages.tsv'
HEADER = 'name\tversion\tlicense\tpublished_crate_sha256\tfiles\ttree_sha256\ttrimmed_manifest'
TRIM = {  # package: dependencies whose target-gated tables are removed
    'getrandom': {'wasi'},
    'mio': {'wasi', 'windows-sys'},
    'parking_lot_core': {'redox_syscall', 'windows-link'},
    'socket2': {'windows-sys'},
    'tokio': {'windows-sys'},
    'zerocopy': {'zerocopy-derive'},
}
TABLE_RE = re.compile(r'^\[target\.(?P<cfg>.+?)\.(?:dev-)?dependencies\.(?P<dep>[\w-]+)\]$')
IMPOSSIBLE = ('cfg(windows)', 'cfg(target_os = "wasi")', 'cfg(target_os = "redox")', 'cfg(any())')


def sha(data): return hashlib.sha256(data).hexdigest()


def trim(name, text):
    """Drop impossible-target tables for TRIM[name] and their feature strings."""
    drop = TRIM[name]
    out, skipping, removed = [], False, set()
    for line in text.splitlines(keepends=True):
        bare = line.strip()
        if bare.startswith('['):
            match = TABLE_RE.match(bare)
            skipping = bool(match and match['dep'] in drop
                            and match['cfg'].strip('"\'') in IMPOSSIBLE)
            if skipping:
                removed.add(match['dep'])
        if skipping:
            continue
        feature = re.fullmatch(r'"([\w-]+)\??(?:/[\w-]+)?",?', bare)
        if feature and feature[1] in drop and '/' in bare:
            continue
        out.append(line)
    if removed != drop:
        raise ValueError(f'{name}: expected to drop {sorted(drop)}, dropped {sorted(removed)}')
    result = ''.join(out)
    before, after = tomllib.loads(text), tomllib.loads(result)
    for key in (set(before) | set(after)) - {'target', 'features'}:
        if before.get(key) != after.get(key):
            raise ValueError(f'{name}: trimming changed [{key}]')
    return result


def tree_digest(files):
    return sha(''.join(f'{sha(files[p])}  {p}\n' for p in sorted(files)).encode())


def read_tree(directory):
    return {p.relative_to(directory).as_posix(): p.read_bytes()
            for p in sorted(directory.rglob('*')) if p.is_file()}


def read_archive(path, name, version):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(path.read_bytes())) as tar:
        for member in tar:
            if not member.isfile():
                continue
            prefix, _, relative = member.name.partition('/')
            if prefix != f'{name}-{version}' or '..' in relative.split('/'):
                raise ValueError(f'Unexpected archive member: {member.name}')
            files[relative] = tar.extractfile(member).read()
    if name in TRIM:
        files['Cargo.toml'] = trim(name, files['Cargo.toml'].decode()).encode()
    return files


def rows():
    lines = TABLE.read_text().splitlines()
    if lines[0] != HEADER:
        raise ValueError('packages.tsv header changed')
    return [dict(zip(HEADER.split('\t'), line.split('\t'), strict=True)) for line in lines[1:]]


def check(row, files):
    label = f"{row['name']} {row['version']}"
    if len(files) != int(row['files']) or tree_digest(files) != row['tree_sha256']:
        raise ValueError(f'Vendored tree differs from packages.tsv: {label}')
    package = tomllib.loads(files['Cargo.toml'].decode())['package']
    if (package['name'], package['version'], package['license']) != (
            row['name'], row['version'], row['license']):
        raise ValueError(f'Package identity differs: {label}')


def verify(archives=None):
    table = rows()
    present = {p.name for p in sorted(VENDOR.iterdir())}
    expected = {f"{r['name']}-{r['version']}" for r in table}
    if present != expected:
        raise ValueError(f'Vendored directory set differs: {sorted(present ^ expected)}')
    for row in table:
        directory = f"{row['name']}-{row['version']}"
        files = read_tree(VENDOR / directory)
        check(row, files)
        if archives:
            path = archives / f'{directory}.crate'
            if sha(path.read_bytes()) != row['published_crate_sha256']:
                raise ValueError(f'Published archive digest differs: {directory}')
            if read_archive(path, row['name'], row['version']) != files:
                raise ValueError(f'Vendored files differ from the published archive: {directory}')
    lock = tomllib.loads((ROOT / 'src/net-utils/Cargo.lock').read_text())['package']
    external = [p['name'] for p in lock if 'source' in p]
    if external:
        raise ValueError(f'net-utils lock has external sources: {external}')
    locked = {(p['name'], p['version']) for p in lock}
    unused = [r['name'] for r in table if (r['name'], r['version']) not in locked]
    if unused:
        raise ValueError(f'Vendored packages are not locked: {unused}')
    return len(table), sum(int(r['files']) for r in table), len(lock)


def controls():
    row = next(r for r in rows() if r['name'] == 'tokio')
    files = read_tree(VENDOR / f"tokio-{row['version']}")
    changed = dict(files); changed['src/lib.rs'] = changed['src/lib.rs'][:-1] + b' '
    missing = {k: v for k, v in files.items() if k != 'LICENSE'}
    extra = dict(files, **{'src/extra.rs': b''})
    rejected = 0
    for mutated in (changed, missing, extra):
        try:
            check(row, mutated)
        except ValueError:
            rejected += 1
    try:  # A live Linux dependency must never be trimmed.
        TRIM['mio'].add('libc')
        trim('mio', read_tree(VENDOR / 'mio-1.2.5')['Cargo.toml.orig'].decode())
    except ValueError:
        rejected += 1
    finally:
        TRIM['mio'].discard('libc')
    if rejected != 4:
        raise AssertionError(f'Only {rejected}/4 negative controls were rejected')
    return rejected


def write(archives):
    lines = [HEADER]
    for path in sorted(archives.glob('*.crate')):
        name, version = re.fullmatch(r'(.+?)-(\d[^/]*)\.crate', path.name).groups()
        files = read_archive(path, name, version)
        target = VENDOR / f'{name}-{version}'
        if not target.exists():
            for relative, data in files.items():
                out = target / relative
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
        package = tomllib.loads(files['Cargo.toml'].decode())['package']
        lines.append('\t'.join((name, version, package['license'], sha(path.read_bytes()),
                                str(len(files)), tree_digest(files), 'yes' if name in TRIM else 'no')))
    TABLE.write_text('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archives', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.write:
        write(args.archives)
    count, files, locked = verify(args.archives)
    print(f'Verified {count} vendored packages and {files} files; '
          f'{locked} locked net-utils packages, 0 external sources.')
    if args.archives:
        print('Every file matches its published archive; only the listed manifests are trimmed.')
    if args.self_test:
        print(f'Negative controls rejected ({controls()}/4).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError) as error:
        print(f'vendor: {error}', file=sys.stderr)
        sys.exit(1)
