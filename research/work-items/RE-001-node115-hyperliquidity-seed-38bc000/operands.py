"""RE-001 #3914. Rebuild the seed and follow its two LazyLocks and panic locations."""
import csv
import json
import lzma
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/seed_registry_115.rs', '../../../src/l1-shared/src/hyperliquidity/registry.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE/'verify.py'))
import unwind_compare_115 as u
import unwind_registry as registry

need = V['need']
SEED = 0x38bc000
BUILD_MODE = HERE.parent/'RE-006-node115-transport-4of4-dec24-build-mode-initializer'


def stage(d):
    V['stage'](d)
    src = (d/'seed.rs').read_text()
    src = src.replace('mod meta { use super::*;', 'mod meta {')
    # Two empty small maps followed by two scalar zero stores at 0x3d25c00.
    src = src.replace('pub rest: [u64; 6]', 'pub second: L1Map<usize, TokenBalance>, pub a: u64, pub b: u64')
    src = src.replace('L1Map::Large(BTreeMap::new()), rest: [0; 6]',
                      'L1Map::Small(VecDeque::new()), second: L1Map::Small(VecDeque::new()), a: 0, b: 0')
    # Constrain the source locations. The line numbers are inputs to the build.
    a = src.index('    pub fn spot_info(&self')
    b = src.index('\n}', a)
    spot, token = (m.replace(' { ', ' {\n').replace(' }', '\n}') for m in src[a:b].splitlines())
    loc = 'impl SpotMeta {'+'\n'*117+token.replace('\nself', '\n    self')
    loc += '\n'*(588-loc.count('\n'))+spot.replace('\n&', '\n        &')
    (d/'spot_meta.rs').write_text(loc+'\n}\n')
    src = src[:src.index('impl SpotMeta {')]+'    include!("spot_meta.rs");'+src[b+2:]
    src = src.replace('{ self.levels.first().unwrap().1 }', '{\n        self.levels.first().unwrap().1\n    }')
    at = src.index('        self.levels.first()')
    src = src[:at]+'\n'*(359-src[:at].count('\n'))+src[at:]
    (d/'seed.rs').write_text(src)
    for args in (V['LIB'], V['BIN']):
        subprocess.run(V['RUSTC']+args+['--remap-path-prefix=seed.rs=l1/src/hyperliquidity.rs',
                                        '--remap-path-prefix=spot_meta.rs=l1/src/spot_meta.rs'],
                       cwd=d, check=True, stdout=subprocess.PIPE)


def rebuild():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stage(d)
        objects = [u.Object(p.read_bytes()) for p in sorted(d.glob('main.*.rcgu.o'))]
    defs = {o.text(name): (o, s, i, n) for o in objects for name, _, s, i, n in o.syms if name and s}
    hits = [place for name, place in defs.items() if 'Hyperliquidity4seed' in name]
    seed, = hits

    def resolve(obj, idx):
        name, _, s, at, size = obj.syms[idx]
        if s:
            return obj, s, at, size or len(obj.section(s))
        return defs[obj.text(name)]
    return seed, resolve


def run():
    node = V['Node']()
    t = u.load_target()
    seed, resolve = rebuild()
    record, = json.loads((HERE/'census.json').read_bytes())['records']
    with lzma.open(HERE.parent/'RE-001-node115-five-operand-audit/findings.tsv.xz', 'rt') as f:
        prior = {int(r['field']) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)
                 if r['window'] == hex(SEED) and r['class'] == 'not recorded in the evidence'}
    need(len(prior) == 20, 'audit offsets')
    lines = ['offset\taddend\taddress\tobject_hex\tpointers']
    functions = {}

    def body(va, obj, s, at, n):
        have, mask = obj.body(s, at, n)
        want = t.body(va, n)
        need(t.fdes[va]['end'] == va+n and u.same_code(have, mask, want)
             and obj.relaxed(s, at, have, want), f'body {va:#x}')
        frame = obj.frame(s, at)
        need(u.cause(frame, t.frame(va)) == 'equal', 'frame')
        item = dict(code=have.hex(), mask=mask, frame=registry.frame_digest(frame),
                    raw=sum(i == j for i, j in zip(have, want, strict=True)))
        need(functions.setdefault(hex(va), item) == item, 'different sources')
        return have

    need(body(SEED, *seed) == (HERE/'bodies.bin').read_bytes(), 'seed object')
    obj, sec, at, n = seed
    need(at == 0 and len(obj.relocations(sec)) == len(record['relocations']) == 69, 'seed fields')
    for row in record['relocations']:
        off = row['offset']
        k, j, add = obj.relocations(sec)[off]
        need((k, add) == (row['kind'], row['addend']), 'object field')
        dest = SEED+off-add+int.from_bytes(t.body(SEED+off, 4), 'little', signed=True)
        need(dest == row['target_destination'], 'destination')
        if off not in prior:
            continue
        prior.remove(off)
        p, s, start, size = resolve(obj, j)
        raw = p.section(s)[start:start+size]
        need(k == 2 and size in (24, 32, 40, 88) and raw == node.read(dest, size), 'object bytes')
        refs = []
        for pos, (kind, idx, delta) in sorted(p.relocations(s).items()):
            if not start <= pos < start+size:
                continue
            q, h, base, length = resolve(p, idx)
            target = node.slots[dest+pos-start]
            need(kind == 1, 'nested relocation')
            if size == 24:
                count, line, col = struct.unpack_from('<QII', raw, 8)
                path = q.section(h)[base+delta:base+delta+count]
                need(len(path) == count and node.read(target, count) == path, 'file name')
                label = f'{path.decode()}:{line}:{col}'
            elif size == 32:
                # The seed stand-in for argument_summary remains a six-byte jump.
                # Compare the independent foundation build for the actual callback.
                placed = (BUILD_MODE/'placed.bin').read_bytes()
                need(target == 0x1568de0 and length == 6 and len(placed) == 2364 and
                     node.read(target, len(placed)) == placed, 'separate build mode placement')
                label = 'build_mode (separate build)'
            else:
                need(delta == 0, 'callback offset')
                body(target, q, h, base, length)
                label = 'default' if size == 88 else 'Once'
            refs.append(f'{pos-start}:{target:#x}:{label}')
        need(len(refs) == (2 if size == 40 else 1), 'pointer count')
        lines.append(f'{off}\t{add}\t{dest:#x}\t{raw.hex()}\t'+','.join(refs))
    need(not prior and len(functions) == 6, 'coverage')
    print(V['SHA'], '20 fields, 6 bodies with equal frames')
    return {'operands.tsv': '\n'.join(lines)+'\n',
            'operand-bodies.json': json.dumps(functions, sort_keys=True, indent=2)+'\n'}


if __name__ == '__main__':
    check_manifest()
    for name, data in run().items():
        need((HERE/name).read_text() == data, name)
