"""#115 TWAP spec writers, lower and middle pretty JSON families."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-twap-spec-2d2b7f0'
PREFIX = 'node115-re006-pretty-spec-'
sys.path.insert(0, str(ITEMS/'RE-006-twap-duration-391ac90'))
from writers import (SHA, Target, census, check, equal, flip, frame, instructions,
                     key, reject, sha)

CASES = {
    'lower': [(0x2d2b7f0, 0x2d27b80, 0x2d2a970, 0x25b0f10),
              (0x2d2ba60, 0x2d27ed0, 0x2d2b240, 0x2590000)],
    'middle': [(0x38ca280, 0x38c6fc0, 0x38c8d00, 0x37be790),
               (0x38ca540, 0x38c6a20, 0x38c9dd0, 0x4504e20)],
}
SLOTS = {0x64e0b08: (0x5c54800, 'Error6syntax'), 0x64df730: (0x1680e60, 'panicking5panic'),
         0x64df520: (0x1681da0, 'panic_const_add_overflow')}


def bindings(low, asset):
    if low:
        return [0x6168d7, 0x25a2440, 0x6168d8, 0x25a2440, 0x6168d1, asset,
                0x616834, 0x26077c0, 0x26a6c80, 0x6168d9, 0x259c340, 0x6168da,
                0x25b5b60, 0x6168db, 0x2594020, 0x2e46cf0, 0x64e0b08, 0x231e050,
                0x5f2167, 0x6433bb0, 0x64df730, 0x231e050, 0x6452d78, 0x64df520]
    return [0x7a03fc, 0x4649840, 0x7a045d, 0x4649840, 0x7a045e, 0x4713ba0,
            asset, 0x7a03ff, 0x4713ba0, 0x3d52960, 0x7a045f, 0x4646890, 0x7a0460,
            0x4643ed0, 0x7a0461, 0x4646990, 0x3918430, 0x64e0b08, 0x43bd910,
            0x7db8e6, 0x6493ad0, 0x64df730, 0x43bd910, 0x43bd910, 0x646ed90, 0x64df520]


def literal(t, o, s, dst):
    if s['st_shndx'] == 'SHN_UNDEF':
        o, s = t.external[s.name]
    ix = s['st_shndx']
    equal(s['st_value'], 0)
    b = o.bytes(ix)
    if not o.relocs[ix]:
        equal(t.read('.rodata', dst, len(b)), b)
        if len(b) > 2:
            equal(b, b'internal error: entered unreachable code')
        reject(equal, flip(b, 0), b)
        return b
    equal(len(b), 24)
    equal(list(o.relocs[ix]), [0])
    kind, path, ad = o.relocs[ix][0]
    equal((kind, ad), (1, 0))
    ptr, length, line, col = struct.unpack('<QQII', b)
    start = path['st_value']
    src = o.bytes(path['st_shndx'])[start:start+length]
    check(src.endswith(b'/js/src/ser.rs'), 'scratch serde_json')
    equal((line, col), (664, 42) if dst in (0x6433bb0, 0x6493ad0) else (2022, 9))
    equal(t.rel[dst], 0x449ad3)
    check(t.read('.rodata', t.rel[dst], 59).endswith(b'/serde_json/src/ser.rs'), 'serde_json')
    equal(t.read('.data.rel.ro', dst, 24), struct.pack('<QQII', ptr, 59, line, col))
    print('Location', hex(dst), length, 59, line, col)
    return b'Location'


def compare(t, group):
    low = group == 'lower'
    paths = [ROOT/f'work/i75/spec-{side}'/group for side in 'ab']
    files = sorted(paths[0].glob('*.o'))
    equal(len(files), 16)
    objs = []
    for p in files:
        q = paths[1]/p.name
        check(not p.samefile(q) and p.read_bytes() == q.read_bytes(), 'CGU pair')
        objs.append(census.Obj(p))
    print(group, '16 paired CGUs')
    t.external = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                  if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    (o, fn), = [(o, f) for o in objs for f in o.funcs if '10write_spec' in f[0]]
    name, raw, fields, ix, off = fn
    equal((off, o.bytes(ix), len(raw)), (0, raw, 613 if low else 696))
    roles = ['serialize_entry']*2 + (['5entry'] if low else ['serialize_key', 'serialize_u64'])
    roles += ['serialize_key', 'Side']+['5entry']*3+['finish']+['do_reserve']*(2 if low else 3)
    equal(len(roles), sum(k == 4 for i, k, s, ad in fields))
    asset_off = 213 if low else 277
    for a, state, order, asset in CASES[group]:
        ref = t.code(a)
        equal(len(raw), len(ref))
        equal(instructions(t, state)[305], ('call', hex(a)))
        equal(instructions(t, order)[396], ('call', hex(a)))
        print('FDE', hex(a), hex(a+len(raw)), 'via', hex(state+305), hex(order+396), sha(raw))
        frame(t, o, fn, a)
        names = iter(roles)
        keys, out = [], bytearray(raw)
        ops = instructions(t, a)
        for (i, k, s, ad), dst in zip(fields, bindings(low, asset), strict=True):
            equal((raw[i:i+4], ad), (bytes(4), -4))
            sym = key(o, s)
            if k == 2:
                value = literal(t, o, s, dst)
                if len(value) <= 2:
                    keys.append(value)
                role = repr(value)
            elif k == 9:
                addr, role = SLOTS[dst]
                equal(t.rel[dst], addr)
                check(role in sym, role)
                print('GOT', hex(addr), sha(t.code(addr)))
            else:
                equal(k, 4)
                role = next(names)
                check(role in sym, sym)
                equal(ops[i-1], ('call', hex(dst)))
                child = t.code(dst)
                equal(t.coverage[dst]['target_body_sha256'], sha(child))
                matches = [f for u in objs for f in u.funcs if f[0] == sym]
                sizes = []
                for f in matches:
                    mask = {j for h, *_ in f[2] for j in range(h, h+4)}
                    diffs = ('extent' if len(f[1]) != len(child) else
                             sum(x != y and j not in mask for j, (x, y) in enumerate(zip(f[1], child))))
                    sizes.append((len(f[1]), sha(f[1]), diffs))
                print('helper', hex(dst), len(child), sha(child), 'object and outside RELA', sizes)
            struct.pack_into('<i', out, i, dst+ad-a-i)
            print('RELA', i, k, ad, hex(dst), role)
        equal(keys, b'r R a s z d sp'.split())
        equal(out, ref)
        other, = [p[3] for p in CASES[group] if p[0] != a]
        bad = bytearray(out)
        struct.pack_into('<i', bad, asset_off, other-4-a-asset_off)
        reject(equal, bad, ref)
        reject(equal, out[:-1], ref)
        reject(equal, out+b'\0', ref)
        for i in range(len(ref)):
            reject(equal, flip(out, i), ref)
        diff = [i for i in range(len(raw)) if raw[i] != ref[i]]
        print('raw diff', diff, 'placed', sha(out), 'diff []')
        yield a, raw, out, len(raw)-len(diff), len(fields)


def register():
    equal(ROOT/REL, HERE)
    sys.path.insert(0, str(ITEMS/'RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin',
                       'spec.rs', 'spec.py', 'build.sh', 'offline.log')
    registry.main()


def run(args):
    print('Linux x86-64 #115', SHA)
    t = Target()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    sec = t.elf.get_section_by_name('.data.rel.ro')
    t.sections[sec.name] = sec['sh_addr'], sec.data()
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    additions, metrics = [], []
    raw_blob, placed = bytearray(), bytearray()
    for group in CASES:
        for file in ('src/twap.rs', 'src/main.rs', 'Cargo.toml', 'Cargo.lock'):
            print(group, file, sha((ROOT/f'work/i75pretty/spec-{group}/harness'/file).read_bytes()))
        for a, raw, out, count, fields in compare(t, group):
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(placed), body_sha256=sha(out))
            additions.append(dict(id=PREFIX+f'{a:x}', component='orderbook', target='node115',
                start=a, end=a+len(out), label=f'TwapSpec pretty JSON with {group} asset writer ({a:#x})',
                target_body_sha256=sha(out), source_kind='Independent Rust 1.95.0 rebuild',
                source=src, boundary_basis='Complete #115 FDE, CFI and rustc 1.95.0 post-ThinLTO '
                'STT_FUNC with target-assisted placement', evidence=REL+'/windows.json', relocations=None))
            metrics.append(dict(start=a, raw_sha256=sha(raw), raw_equal=count,
                                placed_equal=len(out), fields=fields))
            raw_blob.extend(raw)
            placed.extend(out)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=additions,
                  comparisons=metrics)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    for path, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('raw.bin', raw_blob), ('bodies.bin', placed)]:
        if args.generate:
            (HERE/path).write_bytes(data)
        equal((HERE/path).read_bytes(), data)
    if args.register:
        register()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
