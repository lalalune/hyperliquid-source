"""Static #115 TWAP serialization, including the borrowed duration field."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent/'RE-006-twap-content-2037380'))
from twap import (SHA, Target, byte_windows_io, census, check, equal, flip, instructions,
                  key, reject, sha, capstone, elftools)

DURATION = 0x391ac90
PREFIX = 'node115-re006-duration-'
BASE = HERE.parent/'RE-006-node115-orderbook-twap-writers'
WAVE = HERE.parent/'RE-006-node115-orderbook-fde-wave4'
FAMILY = {
    'write_map_len': [0x25e7540, 0x25e7670, 0x3d4f6d0, 0x3d4f9a0],
    'write_array_len': [0x25e7940, 0x25e7c10, 0x3d50270, 0x3d50540],
    'write_str': [0x25e8750, 0x25e8bf0, 0x41c6110, 0x41c6610],
    'write_uint': [0x25e9c70, 0x25e9f10, 0x3d51450, 0x3d517e0],
    'write_f64': [0x25e85a0],
    'serialize_f64': [0x4199450],
    'to_u8': [0x25eab50, 0x3d52310],
    'Side': [0x26a6d60, 0x3d52a40],
    'finish_grow': [0x231dc90, 0x43bd550],
    'do_reserve_and_handle': [0x231e050, 0x43bd910],
    'serialize_newtype_struct': [0x419f260, 0x41a0bd0],
    'collect_str': [0x227e5c0, 0x227e960, 0x41b0a80, 0x41b0e20],
    'to_hex_raw': [0x64e4d08],
}
ROLES = {a: role for role, addresses in FAMILY.items() for a in addresses}


def rows(name):
    for line in (HERE/name).read_text().splitlines():
        yield [int(v, 0) for v in line.split()]


def word(b, i):
    return struct.unpack_from('<I', b, i)[0]


def frame(t, obj, fn, a):
    eh, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    data = obj.bytes(eh)
    pc, = [i for i, (k, s, ad) in obj.relocs[eh].items()
           if (k, s['st_shndx'], ad) == (2, fn[3], 0)]
    start = pc-8
    cie = pc-4-word(data, pc-4)
    original = data[start:start+4+word(data, start)]
    equal(word(original, 12), len(fn[1]))
    equal([i for i in obj.relocs[eh] if start <= i < start+len(original)], [pc])
    f = t.frames[a]
    p, c = f['fde'], f['cie']
    equal(f['lsda'], None)
    equal(data[cie:cie+24], t.read('.eh_frame', c, 24))
    equal(data[cie+9:cie+12], b'zR\0')
    size = 4+word(t.read('.eh_frame', p, 4), 0)
    ref = t.read('.eh_frame', p, size)
    pad = size-len(original)
    check(pad in (-4, 0, 4), 'CFI length')
    if pad < 0:
        equal(original[pad:], bytes(-pad))
    placed = bytearray(original[:size]+bytes(max(0, pad)))
    struct.pack_into('<IIi', placed, 0, size-4, p+4-c, a-p-8)
    equal(placed, ref)
    for i in (4, 8, 12, 17):
        reject(equal, flip(placed, i), ref)
    print('CFI', hex(c), hex(p), original.hex(), 'padding delta', pad, placed.hex())


class Build:
    def __init__(self, variant):
        self.functions = []
        self.extern = {}
        dirs = [ROOT/f'work/i75/fresh-{s}'/variant for s in 'ab']
        files = sorted(dirs[0].glob('*.o'))
        equal([p.name for p in files], sorted(p.name for p in dirs[1].glob('*.o')))
        check(files, 'missing CGUs')
        for p in files:
            q = dirs[1]/p.name
            check(not p.samefile(q) and p.read_bytes() == q.read_bytes(), 'build pair')
            o = census.Obj(p)
            self.functions.extend((o, f) for f in o.funcs)
            for s in o.st.iter_symbols():
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                    self.extern[s.name] = (o, s)
        print(variant, len(files), 'paired CGUs')

    def literal(self, obj, s):
        if s['st_shndx'] == 'SHN_UNDEF':
            obj, s = self.extern[s.name]
        ix = s['st_shndx']
        equal((s['st_value'], len(obj.relocs[ix])), (0, 0))
        value = obj.bytes(ix)
        check(0 < len(value) <= 16, 'literal length')
        return value

    def find(self, t, a, digest, layout):
        hits = []
        for o, f in self.functions:
            name, raw, fields, ix, off = f
            if len(raw) != len(t.code(a)) or (digest and sha(raw) != digest):
                continue
            if not any(tag in name for tag in ('TwapOrder', 'TwapState', 'serialize_field')):
                continue
            if len(fields) != len(layout):
                continue
            if any(t.read('.rodata', dst, len(b)) != b
                   for (_, k, s, _), dst in zip(fields, layout) if k == 2
                   for b in [self.literal(o, s)]):
                continue
            hits.append((o, f))
        check(hits, f'no candidate for {a:#x}')
        # Identical marker instantiations give no information on market identity.
        equal(len({f[1] for o, f in hits}), 1)
        return min(hits, key=lambda pair: pair[1][0])


def duration(t, builds, layout):
    # The two vault branches and string call supply the three destinations.
    vault = t.code(0x44f9110)
    def rip(off):
        return 0x44f9110+off+4+struct.unpack_from('<i', vault, off)[0]
    equal(t.read('.rodata', rip(17), 17), b'leader_commission')
    equal((vault[22], t.code(DURATION)[22]), (17, 1))
    for p in (0x39195a0, 0x391a840):
        calls = instructions(t, p)
        equal(calls[696], ('movsd', 'xmm0, qword ptr [r15 + 0x10]'))
        equal(calls[710], ('call', hex(DURATION)))
        equal(calls[739], ('call', '0x39199f0'))
        z = layout[p][18]
        equal(t.read('.rodata', z, 2), b'zd')
        equal(layout[DURATION], [rip(6), z+1, rip(44), rip(73)])
        print('duration via', hex(p+710), 'after', hex(z), 'vault helpers', hex(rip(6)), hex(rip(44)))
    ops = instructions(t, DURATION)
    equal(ops[0], ('cmp', 'byte ptr [rsi + 0xb], 0'))
    equal(ops[4], ('je', '0x4199450'))
    equal(ops[71], ops[4])
    equal(ops[21], ('mov', 'edx, 1'))
    equal(ops[59], ('cmp', 'rax, 2'))
    for variant, n in [('base', 126), ('outlined', 99)]:
        build = builds[variant]
        (owner, parent), = [(o, f) for o, f in build.functions if len(f[1]) == 1101 and 'serialize_field' in f[0]]
        i, k, symbol, ad = parent[2][21]
        equal((i, k, ad), (711, 4, -4))
        child, = [f for o, f in build.functions if f[0] == key(owner, symbol).removeprefix(".text.")]
        equal(len(child[1]), n)
        print('duration child', variant, n, sha(child[1]))
        if n == 99:
            equal([(i, k) for i, k, _, _ in child[2]], [(6, 4), (17, 2), (44, 4), (73, 4)])
        else:
            reject(equal, child[1], t.code(DURATION))


def place(t, build, a, fn, obj, layout, stats):
    name, raw, fields, ix, off = fn
    ref = t.code(a)
    n = len(raw)
    equal((off, obj.bytes(ix), n), (0, raw, len(ref)))
    print('FDE', hex(a), hex(a+n), name.split('17h')[0])
    frame(t, obj, fn, a)
    out = bytearray(raw)
    mask = set()
    ops = instructions(t, a)
    for (i, k, s, ad), dst in zip(fields, layout[a], strict=True):
        equal((ad, raw[i:i+4]), (-4, bytes(4)))
        check(i >= 1 and i+4 <= n, 'field range')
        mask.update(range(i, i+4))
        if k == 2:
            data = build.literal(obj, s)
            equal(t.read('.rodata', dst, len(data)), data)
            reject(equal, flip(data, 0), t.read('.rodata', dst, len(data)))
            role = repr(data)
            stats['literal'] += 1
        else:
            symbol = key(obj, s)
            if k == 9:
                equal((dst, t.rel[dst]), (0x64e4d08, 0x2eabb50))
                stats['GOT'] += 1
            else:
                equal(k, 4)
                op = i-2 if raw[i-2:i] == b'\x0f\x84' else i-1
                check(ops[op][0] in ('call', 'jmp', 'je') and ops[op][1] == hex(dst), 'branch')
                stats['branch'] += 1
            if dst in layout:
                role = 'serialize_field'
                check(0x2e47020 <= dst < 0x2e49000 or 0x3918900 <= dst < 0x391b500, 'field')
                stats['internal'] += 1
                if dst == DURATION:
                    equal((i, a in (0x39195a0, 0x391a840)), (711, True))
                    equal(t.selected[dst][1][0], symbol)
                if dst in (0x2e47020, 0x3919b40, 0x2e48540, 0x3918a90):
                    # Same text and field widths, different one-byte literals.
                    (u, child), = [(u, h) for u, h in build.functions if h[0] == symbol]
                    equal(build.literal(u, child[2][0][2]),
                          b'E' if dst in (0x2e47020, 0x3919b40) else b'S')
            else:
                role = ROLES[dst]
            check(role in symbol, f'{role} {symbol}')
            if dst not in layout:
                helper = [f for _, f in build.functions if f[0] == symbol]
                p = t.rel[dst] if k == 9 else dst
                for f in helper:
                    gaps = {j for pos, *_ in f[2] for j in range(pos, pos+4)}
                    other = t.code(p)
                    delta = ('extent' if len(f[1]) != len(other) else
                             sum(x != y and j not in gaps for j, (x, y) in enumerate(zip(f[1], other))))
                    stats.setdefault('helpers', set()).add((hex(p), role, len(f[1]), sha(f[1]), str(delta)))
                if not helper:
                    stats.setdefault('helpers', set()).add((hex(p), role, 0, '-', 'external'))
        print('RELA', i, k, ad, role, hex(dst))
        struct.pack_into('<i', out, i, dst+ad-a-i)
    equal(len(mask), 4*len(fields))
    equal(out, ref)
    reject(equal, out[1:], ref)
    reject(equal, out+b'\0', ref)
    for i in range(n):
        reject(equal, flip(out, i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', out, i)[0]+1)
        reject(equal, bad, ref)
    diff = [i for i in range(n) if raw[i] != ref[i]]
    check(set(diff) <= mask, 'outside RELA')
    print('raw', sha(raw), n-len(diff), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), n-len(diff)


def register(changes):
    sys.path.insert(0, str(HERE.parent/'RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin', 'writers.py',
                       'placements.txt', 'incoming.txt', 'build.sh', 'offline.log')
    registry.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for source in (BASE, WAVE, ROOT/'work/i75/model'):
        for path in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/main.rs'):
            print(source.name, path, sha((source/'harness'/path).read_bytes()))
    for source in (BASE/'harness/src/twap.rs', BASE/'harness/src/side.rs',
                   ROOT/'work/i75/model/rmps/src/encode.rs'):
        print(source.name, sha(source.read_bytes()))
    t = Target()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    layout = {a: vals for a, *vals in rows('placements.txt')}
    equal(len(layout), 34)
    coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    equal({dst for vals in layout.values() for dst in vals if dst >= 0x1400000} - layout.keys(),
          set(ROLES))
    for dst, role in sorted(ROLES.items()):
        p = t.rel[dst] if dst == 0x64e4d08 else dst
        code = t.code(p)
        if p == 0x3d517e0:
            equal(len(code), 626)
            calls = {int(arg, 0) for op, arg in instructions(t, p).values() if op == 'call'}
            equal(calls, {0x3d51d10, 0x3d51f40, 0x3d520d0, 0x43bd550, 0x43bd910})
        else:
            equal(coverage[p]['target_body_sha256'], sha(code))
        print('external', hex(dst), hex(p), role, len(code), sha(code))
    reached = set()
    for a, site, dst in rows('incoming.txt'):
        equal(instructions(t, a)[site-a], ('call', hex(dst)))
        reached.add(dst)
        print('incoming', hex(a), hex(site), hex(dst))
    for _ in range(3):
        reached |= {d for p in reached for d in layout[p] if d in layout}
    equal(reached, set(layout))
    builds = {v: Build(v) for v in ('base', 'outlined', 'wave')}
    duration(t, builds, layout)
    shard = {w['start']: w for w in json.loads(
        Path('research/byte-windows/fp-orderbook.json').read_bytes())['windows']}
    changes, additions, metrics = {}, [], []
    raw_blob, placed = bytearray(), bytearray()
    stats = Counter()
    t.selected = {}
    for a, dests in layout.items():
        variant = ('outlined' if a in (DURATION, 0x39195a0, 0x391a840) else
                   'wave' if 0x38c6000 <= a < 0x38c8000 else 'base')
        digest = None
        if a != DURATION:
            old = shard[a].get('prior_candidate', shard[a])
            equal(old['component'], 'orderbook')
            check(old['id'].startswith(('node115-re006-obtwap-', 'node115-re006-obw4-')), 'prior')
            digest = old['source']['body_sha256']
        obj, fn = builds[variant].find(t, a, digest, dests)
        t.selected[a] = (obj, fn, variant)
    for a, (obj, fn, variant) in t.selected.items():
        out, count = place(t, builds[variant], a, fn, obj, layout, stats)
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(placed), body_sha256=sha(out))
        basis = 'Complete #115 FDE, CFI and post-ThinLTO Rust 1.95.0 STT_FUNC with target-assisted placement'
        if a == DURATION:
            w = dict(id=PREFIX+'391ac90', component='orderbook', target='node115', start=a, end=a+len(out),
                     label='TwapSpec borrowed MessagePack duration d (0x391ac90)',
                     target_body_sha256=sha(out), source_kind='Independent Rust 1.95.0 rebuild',
                     source=source, boundary_basis=basis, evidence=REL+'/windows.json', relocations=None)
            additions.append(w)
        else:
            old = shard[a].get('prior_candidate', shard[a])
            equal((old['target_body_sha256'], old['end']), (sha(out), a+len(out)))
            w = dict(old, prior_candidate=old, source=source, evidence=REL+'/windows.json',
                     relocations=None, boundary_basis=basis)
            check(shard[a] in (old, w), 'changed candidate')
            changes[w['id']] = w
        metrics.append(dict(start=a, variant=variant, raw_sha256=sha(fn[1]), raw_equal=count,
                            placed_equal=len(out), fields=len(fn[2])))
        raw_blob.extend(fn[1])
        placed.extend(out)
    equal((len(additions), len(changes)), (1, 33))
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=additions,
                  replacements=list(changes.values()), comparisons=metrics)
    for entry in sorted(stats.pop('helpers')):
        print('helper target, role, object size, SHA, outside own RELA', *entry)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')], dict(stats))
    for path, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('raw.bin', raw_blob), ('bodies.bin', placed)]:
        if args.generate:
            (HERE/path).write_bytes(data)
        equal((HERE/path).read_bytes(), data)
    if args.register:
        register(changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
