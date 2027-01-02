#!/usr/bin/env python3
"""Check the packages vendored for the three nested node115-db crates.

`--verify` (default) checks src/node115-db/vendor against packages.tsv and the three
locks, offline. `--archives DIR` also compares every file with the published .crate
archives. `--write --archives DIR` recreates the trees and packages.tsv.

Files are byte-identical to the published packages except the manifests of packages
listed in TRIM. Those lose dependencies that the three crates can never compile: optional
dependencies whose feature is off, or tables for another platform. `trim` refuses anything
else. LINT removes one `warnings` entry from a `deny` list: Cargo caps lints for registry
packages but not for path packages, so it would stop the build. OMIT leaves out
test fixtures no build reads, including two Windows DLLs. License texts in ADDED come from
the upstream commit of a package published without one. PATCHED pins files a later packet
changed or added in a vendored tree, each by SHA-256, with that packet named.
"""
import argparse, re, sys, tomllib
import importlib.util
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DB = ROOT / 'src/node115-db'
VENDOR = DB / 'vendor'
TABLE = PACKET / 'packages.tsv'
CRATES = ('rocksdb-checkpoint', 'checkpoint-hash', 'archive-block')
OTHER = {'snap-1.1.1', 'twox-hash-2.1.5'}  # vendored earlier for node115-db itself
ALLOY = {'fixed-cache', 'indexmap', 'k256', 'keccak-asm', 'proptest', 'rand', 'rapidhash', 'rustc-hash', 'secp256k1'}
TRIM = {  # package-version: package names removed from its manifest
    'alloy-consensus-2.1.1': {'borsh', 'c-kzg', 'k256', 'rand', 'secp256k1'},
    'alloy-eip2930-0.2.4': {'borsh'},
    'alloy-eip7702-0.6.4': {'borsh'},
    'alloy-eip7928-0.4.13': {'borsh'},
    'alloy-eips-2.1.1': {'borsh', 'c-kzg'},
    'alloy-primitives-1.7.3': ALLOY - {'indexmap'},
    'const-hex-1.20.0': {'proptest'},
    'cpufeatures-0.3.1': {'libc'},
    'digest-0.10.7': {'const-oid', 'subtle'},
    'generic-array-0.14.9': {'zeroize'},
    'jobserver-0.1.35': {'getrandom'},
    'libloading-0.8.9': {'windows-link'},
    'nybbles-0.4.9': {'proptest'},
    'regex-1.13.2': {'aho-corasick'},
    'regex-automata-0.4.19': {'aho-corasick'},
    'ruint-1.21.1': {'ark-ff', 'fastrlp', 'num-bigint', 'num-integer', 'parity-scale-codec', 'primitive-types',
                     'proptest', 'rand', 'rlp', 'valuable', 'zeroize'},
    'serde_with-3.25.0': {'base64', 'bs58', 'chrono', 'hex', 'indexmap', 'jiff', 'schemars', 'time'},
}
ADDED = {  # package-version: license file copied from the upstream repository at its published commit
    'alloy-consensus-2.1.1': 'LICENSE-MIT',  # alloy-rs/alloy@7ac706c5fb35
    'alloy-eip2124-0.2.0': 'LICENSE-MIT',  # alloy-rs/eips@c2e70c5b8f0b
    'alloy-eip2930-0.2.4': 'LICENSE-MIT',  # alloy-rs/eips@a056a0302cfa
    'alloy-eip7702-0.6.4': 'LICENSE-MIT',  # alloy-rs/eips@f815f2088d79
    'alloy-eip7928-0.4.13': 'LICENSE-MIT',  # alloy-rs/eips@471692f8cf65
    'alloy-eips-2.1.1': 'LICENSE-MIT',  # alloy-rs/alloy@7ac706c5fb35
    'alloy-primitives-1.7.3': 'LICENSE-MIT',  # alloy-rs/core@87080853083c
    'alloy-rlp-0.3.17': 'LICENSE-MIT',  # alloy-rs/rlp@09b1e5b59e04
    'alloy-rlp-derive-0.3.17': 'LICENSE-MIT',  # alloy-rs/rlp@09b1e5b59e04
    'alloy-serde-2.6.1': 'LICENSE-MIT',  # alloy-rs/alloy@5ffccad07c34
    'alloy-tx-macros-2.6.1': 'LICENSE-MIT',  # alloy-rs/alloy@5ffccad07c34
    'librocksdb-sys-0.11.0+8.1.1': 'LICENSE',  # rust-rocksdb/rust-rocksdb@b5394123662b
    'ruint-1.21.1': 'LICENSE',  # alloy-rs/ruint@be3f8050d63d
}
OMIT = {'libloading-0.8.9': 'tests/', 'vcpkg-0.2.15': 'test-data/'}
PATCHED = {  # package-version: {file: SHA-256} replaced or added after vendoring, with the packet that did it
    # RE-012-i11358-native-rocksdb: build.rs copies the recorded bindgen 0.65.1 output (two identical
    # independent builds, observed/bindings.sha256) for x86_64-unknown-linux-gnu, whose offline builder has no libclang.
    'librocksdb-sys-0.11.0+8.1.1': {
        'build.rs': '3b2fddddb8409d4395669dda77ed833d6c0404999ca149d03b9caba98f76b887',
        'bindings-x86_64-unknown-linux-gnu.rs': '536278e8541ca9ce7eac776d647543f05ad06f458263a09ad756eb64f6e2f1ef',
    },
}
LINT = {'base64-0.20.0': ('src/lib.rs', b'    variant_size_differences,\n    warnings\n)]', b'    variant_size_differences\n)]')}

_spec = importlib.util.spec_from_file_location(
    'net_utils_vendor', ROOT / 'research/work-items/RE-012-node115-net-utils-offline-lock/vendor.py')
net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(net)
HEADER = net.HEADER
FOREIGN = re.compile(r'windows|uefi|wasm|wasi|redox|hermit|aarch64|loongarch64|target_os = "(?!linux)')


def dependency_tables(doc):
    """[(target cfg or None, key, spec)] for normal and build dependencies."""
    found = []
    for cfg, scope in [(None, doc), *doc.get('target', {}).items()]:
        for kind in ('dependencies', 'build-dependencies'):
            found += [(cfg, key, spec if isinstance(spec, dict) else {'version': spec})
                      for key, spec in scope.get(kind, {}).items()]
    return found


def trim(label, text):
    """Remove the TRIM[label] dependencies and every feature string that names them."""
    doc, drop, keys, gone = tomllib.loads(text), TRIM[label], set(), set()
    for cfg, key, spec in dependency_tables(doc):
        package = spec.get('package', key)
        if package not in drop:
            continue
        if not spec.get('optional') and not (cfg and FOREIGN.search(cfg) and 'x86_64' not in cfg):
            raise ValueError(f'{label}: {key} is neither optional nor foreign to the target')
        keys.add(key)
        gone.add(package)
    if gone != drop:
        raise ValueError(f'{label}: expected to drop {sorted(drop)}, dropped {sorted(gone)}')
    features = set(doc.get('features', {}))

    def names_dropped(item):
        key = re.fullmatch(r'(?:dep:)?([\w-]+)\??(?:/.*)?', item)[1]
        return key in keys and ('dep:' in item or '/' in item or key not in features)

    out, section, skipping = [], '', False
    for line in text.splitlines(keepends=True):
        bare = line.strip()
        if bare.startswith('['):
            section = bare
            match = re.fullmatch(r'\[(?:target\..+\.)?(?:build-)?dependencies\.([\w-]+)\]', bare)
            skipping = bool(match and match[1] in keys)
        if skipping:
            continue
        if section == '[features]' and '"' in line:
            line = re.sub(r'"([^"]+)"(,?)[ ]?', lambda m: '' if names_dropped(m[1]) else m[0], line)
            if not line.strip():
                continue
        out.append(line)
    result = ''.join(out)
    after = tomllib.loads(result)
    want = [t for t in dependency_tables(doc) if t[2].get('package', t[1]) not in drop]
    if dependency_tables(after) != want:
        raise ValueError(f'{label}: trimming changed other dependencies')
    if after.get('features', {}) != {k: [i for i in v if not names_dropped(i)]
                                     for k, v in doc.get('features', {}).items()}:
        raise ValueError(f'{label}: trimming changed other features')
    for key in (set(doc) | set(after)) - {'target', 'features', 'dependencies', 'build-dependencies'}:
        if doc.get(key) != after.get(key):
            raise ValueError(f'{label}: trimming changed [{key}]')
    return result


def published(path, name, version):
    """Files of a .crate archive with this packet's trims and added license applied."""
    net.TRIM = {}
    files, label = net.read_archive(path, name, version), f'{name}-{version}'
    if label in TRIM:
        files['Cargo.toml'] = trim(label, files['Cargo.toml'].decode()).encode()
    if label in OMIT:
        files = {p: data for p, data in files.items() if not p.startswith(OMIT[label])}
    if label in LINT:
        name, old, new = LINT[label]
        if files[name].count(old) != 1:
            raise ValueError(f'{label}: lint list changed')
        files[name] = files[name].replace(old, new)
    if label in ADDED:
        if ADDED[label] in files:
            raise ValueError(f'{label}: already has {ADDED[label]}')
        files[ADDED[label]] = (path.parent / f'{label}.license').read_bytes()
    for relative, digest in PATCHED.get(label, {}).items():
        files[relative] = patched_file(label, relative, digest)
    return files


def patched_file(label, relative, digest):
    data = (VENDOR / label / relative).read_bytes()
    if net.sha(data) != digest:
        raise ValueError(f'{label}: patched {relative} differs from its pinned digest')
    return data


def rows():
    net.TABLE = TABLE
    return net.rows()


# Vendored here, no longer locked by the three storage crates, still path-patched by other manifests.
# 850c6162db and 68ab6f85a1 moved archive-block and checkpoint-hash to cpufeatures 0.3.2
# (src/node115-l1-block-number-precompile/vendor); src/hl-node and others patch this copy.
SHARED = frozenset(['cpufeatures-0.3.1'])


def patched_elsewhere(label):
    """True when a first-party manifest outside node115-db patches this vendored copy by path."""
    needle = 'node115-db/vendor/' + label + '"'
    for manifest in sorted((ROOT / 'src').glob('*/Cargo.toml')):
        if manifest.parent != DB and needle in manifest.read_text():
            return True
    return False


def verify(archives=None):
    table = rows()
    labels = [f"{r['name']}-{r['version']}" for r in table]
    if {p.name for p in sorted(VENDOR.iterdir())} - OTHER != set(labels):
        raise ValueError('Vendored directory set differs from packages.tsv')
    for row, label in zip(table, labels):
        files = net.read_tree(VENDOR / label)
        net.check(row, files)
        for relative, digest in PATCHED.get(label, {}).items():
            patched_file(label, relative, digest)
        if (row['trimmed_manifest'] == 'yes') != (label in TRIM):
            raise ValueError(f'Trim record differs: {label}')
        if archives:
            path = archives / f'{label}.crate'
            if net.sha(path.read_bytes()) != row['published_crate_sha256']:
                raise ValueError(f'Published archive digest differs: {label}')
            if published(path, row['name'], row['version']) != files:
                raise ValueError(f'Vendored files differ from the published archive: {label}')
    locked = set()
    for crate in CRATES:
        lock = tomllib.loads((DB / crate / 'Cargo.lock').read_text())['package']
        external = [p['name'] for p in lock if 'source' in p]
        if external:
            raise ValueError(f'{crate} lock has external sources: {external}')
        locked |= {f"{p['name']}-{p['version']}" for p in lock}
    for label in sorted(set(labels) - locked):
        if label not in SHARED or not patched_elsewhere(label):
            raise ValueError(f'Vendored packages are not locked: {sorted(set(labels) - locked)}')
    return len(table), sum(int(r['files']) for r in table)


def controls():
    row = next(r for r in rows() if r['name'] == 'rocksdb')
    files = net.read_tree(VENDOR / f"rocksdb-{row['version']}")
    trials = [dict(files, **{'src/lib.rs': files['src/lib.rs'][:-1] + b' '}),
              {k: v for k, v in files.items() if k != 'LICENSE'},
              dict(files, **{'src/extra.rs': b''})]
    rejected = 0
    for mutated in trials:
        try:
            net.check(row, mutated)
        except ValueError:
            rejected += 1
    original = TRIM['ruint-1.21.1']
    manifest = net.read_tree(VENDOR / 'ruint-1.21.1')['Cargo.toml'].decode()
    for extra in ({'ruint-macro'}, {'no-such-package'}):  # a live dependency, then an absent one
        TRIM['ruint-1.21.1'] = extra
        try:
            trim('ruint-1.21.1', manifest)
        except ValueError:
            rejected += 1
    TRIM['ruint-1.21.1'] = original
    if rejected != 5:
        raise AssertionError(f'Only {rejected}/5 negative controls were rejected')
    return rejected


def write(archives):
    lines = [HEADER]
    for path in sorted(archives.glob('*.crate')):
        name, version = re.fullmatch(r'(.+?)-(\d[^/]*)\.crate', path.name).groups()
        files, label = published(path, name, version), f'{name}-{version}'
        for relative, data in files.items():
            out = VENDOR / label / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
        package = tomllib.loads(files['Cargo.toml'].decode())['package']
        lines.append('\t'.join((name, version, package['license'], net.sha(path.read_bytes()), str(len(files)),
                                net.tree_digest(files), 'yes' if label in TRIM else 'no')))
    TABLE.write_text('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--archives', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.write:
        write(args.archives)
        return
    count, files = verify(args.archives)
    print(f'Verified {count} vendored packages and {files} files; 3 storage locks with 0 external sources.')
    if args.archives:
        print('Every file matches its published archive, apart from the listed trims, omissions, lint edit and added licenses.')
    if args.self_test:
        print(f'Negative controls rejected ({controls()}/5).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError) as error:
        print(f'vendor: {error}', file=sys.stderr)
        sys.exit(1)
