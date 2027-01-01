#!/usr/bin/env python3
"""Private CARGO_HOME (work/ch) for offline builds: the crates cached on this box plus the copies in work/crates.

The registry index of this box lists only packages that it fetched itself. The missing index lines are written from the Cargo.toml in
each .crate; the SHA-256 is that of the file and must equal the one in every lock file. A package that is on no box of ours and is
only used on another operating system gets an index line from the lock file alone. Cargo needs the line to accept the lock; it never
compiles the package. Usage: cargo_home.py LOCK..."""
import collections, glob, hashlib, json, os, re, shutil, struct, sys, tarfile, tomllib
from pathlib import Path

REG = 'index.crates.io-1949cf8c6b5b557f'
HOME = Path('work/ch').resolve()
OLD = [Path.home() / '.cargo', Path('/usr/local/cargo')]
FOREIGN = re.compile(r'(windows|wasi|wit-|redox|winapi|jni|ndk|android|core-foundation|security-framework|js-sys|wasm|web-|schannel|hermit|objc|block2|'
                     r'dispatch2|system-configuration|fsevent|kqueue|mach|r-efi|iana-time-zone-haiku|ntapi|anstyle-wincon|libredox|ipconfig|widestring|winreg|cesu8|combine|plist)')
cache = HOME / 'registry/cache' / REG
index = HOME / 'registry/index' / REG
cache.mkdir(parents=True, exist_ok=True)
crates = {}
for d in OLD:
    for p in sorted((d / 'registry/cache' / REG).glob('*.crate')):
        crates.setdefault(p.name[:-6], p)
for p in sorted(Path('work/crates').glob('*.crate')):
    crates.setdefault(p.name[:-6], p.resolve())
for k, p in crates.items():
    q = cache / f'{k}.crate'
    if not q.exists():
        q.symlink_to(p)


def place(name):
    n = name.lower()
    return {1: f'1/{n}', 2: f'2/{n}', 3: f'3/{n[:1]}/{n}'}.get(len(n), f'{n[:2]}/{n[2:4]}/{n}')


HEAD = bytes([3]) + struct.pack('<I', 2) + b'etag: "local"\0'


def read(path):
    raw = path.read_bytes()
    parts = raw[raw.index(b'\0', 5) + 1:].split(b'\0')
    return {a.decode(): json.loads(b) for a, b in zip(parts[::2], parts[1::2])}


info = {}      # name -> {version: line}
for d in OLD:
    base = d / 'registry/index' / REG / '.cache'
    for p in sorted(base.rglob('*')):
        if p.is_file():
            for v, row in read(p).items():
                info.setdefault(row['name'], {})[v] = row


def manifest(k):
    with tarfile.open(crates[k]) as t:
        return tomllib.loads(t.extractfile(f'{k}/Cargo.toml').read().decode())


def deps(m):
    out = []

    def add(table, kind, target):
        for alias, d in (table or {}).items():
            d = {'version': d} if isinstance(d, str) else d
            out.append({'name': alias, 'req': d.get('version', '*'), 'features': d.get('features', []), 'optional': d.get('optional', False),
                        'default_features': d.get('default-features', d.get('default_features', True)), 'target': target, 'kind': kind,
                        **({'package': d['package']} if 'package' in d and d['package'] != alias else {})})
    for t, target in [(m, None)] + [(v, k) for k, v in m.get('target', {}).items()]:
        add(t.get('dependencies'), 'normal', target)
        add(t.get('build-dependencies', t.get('build_dependencies')), 'build', target)
        add(t.get('dev-dependencies'), 'dev', target)
    return out


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


asked = collections.defaultdict(set)       # features that some package asks of a dependency
made = 0
locks = [tomllib.loads(Path(l).read_text()) for l in sys.argv[1:]]
want = {(x['name'], x['version']): x for d in locks for x in d.get('package', []) if 'registry' in x.get('source', '')}
for (n, v), x in want.items():
    k = f'{n}-{v}'
    if k in crates and v not in info.get(n, {}):
        m = manifest(k)
        f = m.get('features', {})
        row = {'name': n, 'vers': v, 'deps': deps(m), 'cksum': sha(crates[k]), 'features': {}, 'yanked': False}
        new = any(y.startswith('dep:') or '?/' in y for z in f.values() for y in z)
        row['features2' if new else 'features'] = f
        if new:
            row['v'] = 2
        if m['package'].get('links'):
            row['links'] = m['package']['links']
        info.setdefault(n, {})[v] = row
        made += 1
for (n, v), x in want.items():
    if v in info.get(n, {}) and info[n][v]['cksum'] != x['checksum']:
        print('CHECKSUM of the lock differs', n, v)
for n, rows in info.items():
    for row in rows.values():
        for d in row['deps']:
            asked[d.get('package') or d['name']].update(d['features'])
for l in sys.argv[1:]:                      # features asked by the harness itself
    for p in list(sorted(Path(l).parent.rglob('Cargo.toml'))) + list(sorted(Path(l).parent.glob('*.toml'))):
        try:
            for d in deps(tomllib.loads(p.read_text())):
                asked[d.get('package') or d['name']].update(d['features'])
        except Exception:
            pass
stub, blocked, versions = [], set(), collections.defaultdict(set)
for n, v in want:
    versions[n].add(v)
for (n, v), x in want.items():
    if v in info.get(n, {}):
        continue
    if not FOREIGN.match(n):
        blocked.add(f'{n}-{v}')
        continue
    row = {'name': n, 'vers': v, 'deps': [], 'cksum': x['checksum'], 'features': {f: [] for f in asked[n] if f != 'default'} | {'default': []}, 'yanked': False}
    for d in x.get('dependencies', []):
        dn, *dv = d.split(' ')
        ver = dv[0] if dv else None
        row['deps'].append({'name': dn, 'req': f'={ver}' if ver else '*', 'features': [], 'optional': False, 'default_features': True, 'target': None, 'kind': 'normal'})
    info.setdefault(n, {})[v] = row
    stub.append(f'{n}-{v}')
for n, rows in info.items():
    p = index / '.cache' / place(n)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(HEAD + b''.join(v.encode() + b'\0' + json.dumps(r, separators=(',', ':')).encode() + b'\0' for v, r in rows.items()))
shutil.copy(OLD[0] / 'registry/index' / REG / 'config.json', index / 'config.json')
(HOME / 'config.toml').write_text('[net]\noffline = true\n')
missing = sorted(f'{n}-{v}' for n, v in want if f'{n}-{v}' not in crates and f'{n}-{v}' not in stub)
print('crates', len(crates), 'index lines written', made, 'lock-only lines', len(stub), 'blocked', sorted(blocked), 'indexed but not cached', len(missing))
json.dump({'stub': sorted(stub), 'blocked': sorted(blocked), 'uncached': missing}, open('work/cargo_home.json', 'w'), indent=1)
