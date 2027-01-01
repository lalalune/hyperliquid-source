"""RE-001 #3906. Compare the JSON enum key readers and their variant helpers."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

VOID, SCALAR = 0x430a870, 0x430a5e0
SITES = {
    VOID: [(0x3752080, 0x37520b9), (0x3755170, 0x37551a9), (0x3f5fe30, 0x3f5ff4d)],
    SCALAR: [(0x375b050, 0x375b102)],
}
READ, DE = 0x6484240, 0x6484f40
ADD, SUB, PANIC = 0x64df520, 0x64df848, 0x64df4c0
GOT = {ADD: 0x1681da0, SUB: 0x1681e40, PANIC: 0x1680cab}
DESTS = [0x3ef1a90, 0x3fb6840, 0x3f7e790, READ, ADD, DE, SUB, DE, ADD,
         0x42327b0, 0x63f0a50, PANIC]
ROLES = ['peek_error', 'UnitVariantAccess', '::VariantAccess', None, 'panic_const_add_overflow',
         None, 'panic_const_sub_overflow', None, 'panic_const_add_overflow',
         'drop_in_place::<serde_json::error::Error>', '_Unwind_Resume', 'panic_in_cleanup']


def location(t, obj, sym, dest):
    i, pos, _ = obj.referent(sym, 0)
    kind, path, add = obj.relocs[i][pos]
    assert kind == 1 and add >= 0
    j, start, _ = obj.referent(path, add)
    suffix, actual, original, column = ((b'/src/read.rs', 597, 570, 9) if dest == READ
                                        else (b'/src/de.rs', 1882, 1882, 17))
    for record, line, contents in [
        (obj.bytes(i)[pos:pos+24], actual, lambda n: obj.bytes(j)[start:start+n]),
        (t.read(dest, 24), original, lambda n: t.read(t.rel[dest], n)),
    ]:
        ptr, size, row, col = struct.unpack('<QQII', record)
        assert (ptr, row, col) == (0, line, column)
        assert contents(size).endswith(suffix)
    print(hex(dest), suffix.decode(), 'compiled line', actual, 'target line', original, 'column', column)


def scalar_units(root):
    return [(obj, f) for p in sorted(root.glob('map_rows_bin.map_rows.map_rows.*.rcgu.o'))
            for obj in [census.Obj(p)] for f in obj.funcs]


def oracle(entries):
    pair, = [(o, f) for o, f in entries if 'ReferenceOracleScalar' in f[0] and 'StrRead' in f[0] and 'deserialize_enum' in f[0]]
    return pair


def functions(root):
    return [(obj, f) for p in sorted(root.glob('keys.keys.*.rcgu.o'))
            for obj in [census.Obj(p)] for f in obj.funcs]


def key(entries, typ):
    pair, = [(o, f) for o, f in entries if typ in f[0] and
             census.demangle([f[0]])[0].startswith('<keys::'+typ+' as serde_core::de::Deserialize>::deserialize::<&mut serde_json::')]
    return pair


def references(start, code, fields):
    return [start+x+4+struct.unpack_from('<i', code, x)[0] for x, *_ in fields]


def compare(t, frame, root):
    start = frame['start']
    if start == VOID:
        entries = functions(root)
        obj, fn = key(entries, 'NoVoter')
        dests, roles = DESTS, ROLES
    else:
        entries = scalar_units(root)
        obj, fn = oracle(entries)
        dests = [0x3ef1a90, 0x3fb9070, 0x3f7bb00, 0x3fd2750, 0x3fd2750, 0x3ef3450] + DESTS[3:]
        roles = ROLES[:3] + ['unit_variant', 'unit_variant', '::error'] + ROLES[3:]
    name, body, fields, _, _ = fn
    label, = census.demangle([name])
    code = t.read(start, t.fde[start]-start)
    assert len(code) == len(body) == (292 if start == VOID else 653) and 'StrRead' in label
    rels = census.rows_for(fn)
    names = census.demangle([s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.') for _, _, s, _ in fields])
    assert references(start, code, fields) == dests
    assert not census.operand_check(t, obj, fn, start)[1]
    metrics = census.byte_progress.compare(body, code, rels)
    assert metrics['relocation_qualified']
    print(hex(start), label, len(code), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'])
    for field, (off, k, sym, add), dest, role, symbol in zip(
            rels, fields, dests, roles, names, strict=True):
        del field['symbol']
        assert body[off:off+4] == bytes(4) and add == -4
        if role is None:
            assert k == 2 and dest in (READ, DE)
            location(t, obj, sym, dest)
        else:
            assert role in symbol, symbol
            if dest in GOT:
                assert k == 9 and t.rel[dest] == GOT[dest] in t.fde
            elif dest != 0x63f0a50:
                assert k == 4 and dest in t.fde
                candidates = [(o, f) for o, f in entries if f[0] == (sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.'))]
                print(hex(dest), 'target', t.fde[dest]-dest, 'compiled', sorted(len(f[1]) for _, f in candidates))
                if start == SCALAR and dest in (0x42327b0, 0x3fd2750):
                    (_, helper), = candidates
                    assert len(helper[1]) == t.fde[dest]-dest
                    extra = census.byte_progress.compare(helper[1], t.read(dest, len(helper[1])),
                                                         census.rows_for(helper))
                    assert extra['relocation_qualified'] == (dest == 0x3fd2750)
                    if dest == 0x42327b0:
                        assert extra['non_relocation_difference_offsets'] == [45]
                        assert helper[1][44:48] == bytes.fromhex('488b7b08')
                        assert t.read(dest+44, 4) == bytes.fromhex('488d7b08')
                        assert t.read(dest+48, 5) == b'\xe8' + struct.pack('<i', 0x4232440-dest-53)
                        assert 0x4232440 in t.fde
                        print('error drop +44, compiled 488b7b08, target 488d7b08')
                    print('additional helper', hex(dest), extra['raw_equal_bytes'],
                          extra['non_relocation_difference_offsets'])
                if dest in (0x3fb6840, 0x3f7e790, 0x3fb9070, 0x3f7bb00):
                    (helper, variant), = candidates
                    assert ('NoVoter' if start == VOID else 'ReferenceOracleScalar') in symbol and len(variant[1]) == t.fde[dest]-dest
                    target = t.read(dest, len(variant[1]))
                    stats = census.byte_progress.compare(variant[1], target, census.rows_for(variant))
                    assert stats['relocation_qualified'] and not census.operand_check(t, helper, variant, dest)[1]
                    print('variant', hex(dest), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'])
            else:
                assert k == 4
        changed = bytearray(code)
        changed[off] ^= 1
        assert census.byte_progress.compare(body, changed, rels)['relocation_qualified']
        assert references(start, changed, fields) != dests
    for b in [t.read(start+1, len(body)), bytes([code[0]^1])+code[1:]]:
        assert not census.byte_progress.compare(body, b, rels)['relocation_qualified']
    table = unwind(t, frame, obj, fn)
    print('LSDA', table, list(map(hex, dests)))
    if start == VOID:
        _, scalar = key(entries, 'ReferenceOracleScalar')
        assert len(scalar[1]) == 656
        print('local scalar length miss 656 vs 653')
    row = dict(**frame, component='foundation', dependency='vendored-crates', offset=0,
               symbol=label, mangled=name, names=names, bindings=dests,
               exception_table=table, relocations=rels, callers=SITES[start],
               body_sha256=digest(body), target_body_sha256=digest(code), **metrics)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=6, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 6
    t = census.Target()
    print('node115', digest(t.raw))
    assert rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'
    frames = {f['start']: f for f in eh_frame_records(t.raw)[1] if f['start'] in SITES}
    pool, rows = b'', []
    for start, dirs in [(SCALAR, args.dirs[3:]), (VOID, args.dirs[:3])]:
        for caller, pc in SITES[start]:
            assert caller <= pc <= t.fde[caller]-5
            assert t.read(pc, 5) == b'\xe8' + struct.pack('<i', start-pc-5)
            print(hex(caller), hex(pc), t.read(pc, 5).hex())
        first, second = [compare(t, frames[start], d) for d in dirs[:2]]
        assert first == second
        body, row = first
        row['offset'] = len(pool)
        rows.append(row)
        pool += body
    _, other = oracle(scalar_units(args.dirs[5]))
    assert len(other[1]) == 638
    print('eight-unit scalar control', len(other[1]), digest(other[1]))
    control = functions(args.dirs[2])
    for typ, size in [('NoVoter', 285), ('ReferenceOracleScalar', 641)]:
        _, f = key(control, typ)
        assert len(f[1]) == size
        print('without retained drops', typ, size, digest(f[1]))
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, LSDA, shift, bit flip and all displacement controls')
