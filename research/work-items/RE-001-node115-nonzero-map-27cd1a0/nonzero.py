"""Verify the MessagePack map reader and follow its nonzero value diagnostic."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from levels import ARRAY, BYTE, RESUME, SLOTS, c, edge, fde_extents, imports, lea, sha, unwind

ENTRY, PARENT = 0x27cd1a0, 0x1ac1c40
KEY, VALUE, BUILDER = 0x17cdd10, 0x17c1880, 0x2da4e70
GROW, FREE, DROP = 0x64e67f8, 0x64df4a0, 0x277d860
SLOTS[GROW] = 0x43bbe20
WANT = [0x64df480, 0x5f174d, KEY, VALUE, GROW, BUILDER, FREE, FREE, FREE, 0x5f7454,
        0x18bdb30, 0x64df498, FREE, DROP, RESUME, DROP, RESUME]
K = 'alt_state_decode::Unvalidated<alloc::string::String>'
V = 'alt_state_decode::Unvalidated<core::num::nonzero::NonZero<u32>>'
PAIR = K + ', ' + V


def bindings(t, obj, fn, target):
    names = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
             for _, _, s, _ in fn[2]]
    rows = c.rows_for(fn)
    for row, dst, name in zip(rows, WANT, c.demangle(names), strict=True):
        off = row['offset']
        assert row['addend'] == -4
        assert ENTRY + off + 4 + struct.unpack_from('<i', target, off)[0] == dst
        if dst in SLOTS:
            assert row['type'] == 9 and t.rel[dst] == SLOTS[dst] and SLOTS[dst] in t.fde
            row['pointee'] = hex(t.rel[dst])
        elif dst in (0x5f174d, 0x5f7454):
            assert row['type'] == 2
            name = 'Unvalidated' if dst == 0x5f174d else 'duplicate key'
        else:
            assert row['type'] == 4
            if dst == RESUME:
                assert name == '_Unwind_Resume'
            else:
                assert dst in t.fde
        if dst in (GROW, DROP, BUILDER):
            assert PAIR in name
        row.update(symbol=name, destination=hex(dst))
    return rows


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    edge(t, 0x17d5140, 0x17d5177, PARENT)
    edge(t, PARENT, 0x1ac1d75, ENTRY)
    edge(t, ENTRY, 0x27cd273, KEY)
    edge(t, ENTRY, 0x27cd2be, VALUE)
    edge(t, KEY, 0x17cdd4a, 0x1b8ddb0)
    edge(t, VALUE, 0x17c1b26, 0x17f9370)
    assert t.read(0x27cd1ba, 7) == bytes.fromhex('4181fc') + struct.pack('<I', (1 << 20)//32)
    assert t.read(0x27cd228, 4) == bytes.fromhex('48c1e105')
    assert t.read(0x27cd23a, 5) == bytes.fromhex('4489740818')
    for site in (0x27cd265, 0x27cd2b0):
        assert t.read(site, 5) == bytes.fromhex('b90b000000')
    assert lea(t, 0x27cd20f) == 0x5f174d
    assert t.read(0x17f93b3, 4) == bytes.fromhex('490fbe08')
    assert t.read(0x17f93c6, 11) == bytes.fromhex('4885c97e5c894f04c60709')
    table = lea(t, 0x17f943b)
    assert table == 0x6436110 and t.rel[table+24] == 0x26a1680
    assert lea(t, 0x26a168b) == 0x9451ad and t.read(0x9451ad, 13) == b'a nonzero u32'
    print('signed byte TEST/JLE to 0x17f9427, Expected', hex(table), 'slot +24 -> 0x26a1680')
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]
    funcs = [(o, f) for o in objects for f in o.funcs]

    def compare(a, n, tag):
        assert frames[a]['end'] == t.fde[a] == a + n
        obj, fn = next((o, f) for o, f in funcs if len(f[1]) == n and tag in f[0])
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        res = c.byte_progress.compare(fn[1], target, c.rows_for(fn))
        counts, errors, literals = c.operand_check(t, obj, fn, a)
        assert not errors and res['relocation_qualified']
        print(hex(a), hex(a+n), name)
        print('source', sha(fn[1]), 'target', sha(target), 'raw', res['raw_equal_bytes'],
              'non-reloc', res['equal_non_relocation_bytes'])
        return obj, fn, name, target, res, counts, literals

    obj, fn, name, target, res, counts, literals = compare(ENTRY, 838, 'MapVisitor')
    assert PAIR in name and 'visit_map::<&mut rmp_serde' in name and b'duplicate key' in literals
    data_objects = objects + [c.Obj(p) for p in args.deps.glob("map_rows_bin-*.serde_core-*.rcgu.o.rcgu.o")]

    def resolve(sym):
        [value] = [o.bytes(s['st_shndx'])[s['st_value']:s['st_value']+s['st_size']]
                   for o in data_objects for s in o.st.iter_symbols()
                   if s.name == sym.name and isinstance(s['st_shndx'], int)]
        return value

    assert resolve(fn[2][1][2]) == t.read(0x5f174d, 11) == b'Unvalidated'
    rel = bindings(t, obj, fn, target)
    print('fields', *(f"{r['offset']}:{r['type']}:{r['destination']}" for r in rel))
    eh = unwind(t, obj, fn, frames[ENTRY])
    print('CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    for a, site, n, access in [(0x27d5c00, 0x1ac1e23, 630, ARRAY), (0x27db6d0, 0x1ac2138, 640, BYTE)]:
        edge(t, PARENT, site, a)
        symbol = compare(a, n, 'MapVisitor')[2]
        assert PAIR in symbol and access in symbol
    assert 'StringVisitor' in compare(0x1b8ddb0, 1860, 'StringVisitor')[2]
    assert compare(DROP, 120, 'Unvalidated')[2] == rel[13]['symbol']
    fmt = compare(0x26a1680, 25, 'NonZeroVisitor')
    assert 'NonZero<u32>' in fmt[2] and resolve(fmt[1][2][0][2]) == b'a nonzero u32'
    for i in (2, 3, 5):
        ns = sorted({len(f[1]) for _, f in funcs if f[0] == fn[2][i][2].name})
        assert ns and t.fde[WANT[i]] - WANT[i] not in ns
        print('unmatched', hex(WANT[i]), 'target', t.fde[WANT[i]]-WANT[i], 'source', ns)

    for site in (ENTRY, 0x27cd1be, 0x27cd22b, 0x27cd23e, 0x27cd266, 0x27cd2b1):
        changed = bytearray(target)
        changed[site-ENTRY] ^= 1
        assert not c.byte_progress.compare(fn[1], changed, rel)['relocation_qualified']
    for r in rel:
        changed = bytearray(target)
        changed[r['offset']] ^= 1
        assert c.byte_progress.compare(fn[1], changed, rel)['relocation_qualified']
        try:
            bindings(t, obj, fn, changed)
        except AssertionError:
            continue
        raise AssertionError('redirected operand accepted')
    print('six nonfield changes and seventeen redirections rejected')
    row = dict(start=ENTRY, end=t.fde[ENTRY], caller=hex(PARENT), call_site='0x1ac1d75',
               component='foundation', dependency=None, rust_symbol=name,
               symbol='SmallMap<Unvalidated<String>, Unvalidated<NonZeroU32>>::visit_map layout, MessagePack',
               body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=0,
               raw_equal_bytes=res['raw_equal_bytes'], comparison=res, operands=dict(counts),
               relocations=rel, unwind=eh)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(target),
               raw_equal_bytes=res['raw_equal_bytes'], unique_bodies=1, windows=[row])
    for file, data in [('bodies.bin', fn[1]), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            assert (HERE / file).read_bytes() == data


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
