"""RE-001 #3906. Rebuild a JSON ordered set and resolve both enum dispatch tables."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
base = Path('research/work-items/RE-001-node115-foundation-json-trigger-enum')
spec = importlib.util.spec_from_file_location('orders', base / 'rebuild.py')
orders = importlib.util.module_from_spec(spec)
spec.loader.exec_module(orders)
from compare import bindings, call, census, digest, eh_frame_records, load, rebuild, reference, unwind

ENUM, SET, PARENT = 0x3c2ba70, 0x3fbcba0, 0x3740f20
U64, UNIT, TAG = 0x3ef3110, 0x3fd2750, 0x3bdd5e0
DESTS = {
    ENUM: [0x3ef1a90, 0x3fbb170, 0x7b385c, 0x3f7f820, 0x7b387c, U64, UNIT, U64, U64,
           U64, UNIT, 0x3ef3450, UNIT, 0x647dd78, 0x647b348, 0x64e0900, 0x6478240,
           0x64df520, 0x6479770, 0x64df848, 0x6479770, 0x64df520, 0x3d0aa80,
           0x63f0a50, 0x64df4c0],
    SET: [0x3ef1a90, 0x7bf9f8, 0x3f4cb30, ENUM, 0x3710120, 0x392d9f0, 0x3ef3560,
          0x64df4a0, 0x3f38b20, 0x64df4a0, 0x4671240, 0x647de38, 0x3ef2ab0,
          0x392d9f0, 0x647dd08, 0x64df520, 0x647de00, 0x64df848, 0x647de00,
          0x64df520, 0x64df4a0, 0x63f0a50, 0x3f2dd80, 0x3f2dd80, 0x64df4c0,
          0x392d9f0, 0x63f0a50, 0x64df4c0],
}
TABLES = {0x7b385c: 8, 0x7b387c: 8, 0x7bf9f8: 4}
READ = (b'/src/read.rs', 597, 570, 9)
LOCATIONS = {0x6478240: READ, 0x647dd08: READ, 0x6479770: (b'/src/de.rs', 1882, 1882, 17),
             0x647de00: (b'/src/de.rs', 1750, 1750, 17)}
orders.STRINGS[0x6476120] = [b'Perp', b'Spot', b'Token', b'Pdi', b'ActivateDexAbstraction',
                             b'ActivateUnifiedAccount', b'AllBoleTokens']


def jump(t, obj, fn, a, s, add, dest):
    i, base, _ = obj.referent(s, add+4)
    rows = []
    for x in range(0, TABLES[dest]*4, 4):
        k, label, delta = obj.relocs[i][base+x]
        if not (k == 2 and label['st_shndx'] == fn[3]):
            raise AssertionError()
        want = label['st_value']+delta-x-fn[4]
        have = dest + struct.unpack('<i', t.read(dest+x, 4))[0] - a
        if not (0 <= want < len(fn[1]) and 0 <= have < len(fn[1])):
            raise AssertionError()
        rows.append((want, have))
    print(hex(dest), [(hex(w), hex(h)) for w, h in rows])
    return rows


def data(t, objects, symbols, obj, s, dest):
    if dest not in LOCATIONS and dest != 0x647de38:
        return orders.check_data(t, symbols, obj, s, dest)
    o, i, buf = orders.definition(symbols, obj, s)
    if dest == 0x647de38:
        if not (buf == t.read(dest, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
            raise AssertionError()
        (slot,) = o.relocs[i]
        k, sym, add = o.relocs[i][slot]
        if not ((slot, k, add, t.rel[dest+slot]) == (24, 1, 0, 0x38db620)):
            raise AssertionError()
        if not ('SeqVisitor' in sym.name and 'Expected3fmt' in sym.name):
            raise AssertionError()
        owner, fmt = orders.linked(objects, o, sym)
        if not (orders.compare(t, 0x38db620, fmt)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(0x38db620, t.read(0x38db620, 25), fmt[2]) == [0x7a03c9]):
            raise AssertionError()
        if not (orders.definition(symbols, owner, fmt[2][0][2])[2] == t.read(0x7a03c9, 10) == b'a sequence'):
            raise AssertionError()
        print('sequence formatter', hex(t.rel[dest+slot]), digest(fmt[1]))
        return
    suffix, before, after, col = LOCATIONS[dest]
    zero, size, line, column = struct.unpack('<QQII', buf)
    if not ((zero, line, column) == (0, before, col)):
        raise AssertionError()
    k, sym, add = o.relocs[i][0]
    if not (k == 1 and orders.definition(symbols, o, sym, add)[2][:size].endswith(suffix)):
        raise AssertionError()
    zero, n, line, column = struct.unpack('<QQII', t.read(dest, 24))
    if not ((zero, line, column) == (0, after, col)):
        raise AssertionError()
    if not (t.read(t.rel[dest], n).endswith(b'/serde_json'+suffix)):
        raise AssertionError()
    print(hex(dest), suffix, size, before, n, after, col)


def helper(t, objects, symbols, obj, s, dest):
    o, f = orders.linked(objects, obj, s)
    size = t.fde[dest]-dest
    if dest in orders.MISSES:
        n, m, label = orders.MISSES[dest]
        if not ((len(f[1]), size) == (n, m) and label in f[0]):
            raise AssertionError()
        print('miss', hex(dest), n, m, digest(f[1]))
        return
    stats = orders.compare(t, dest, f)
    if dest == 0x392d9f0:
        if not (size == 849 and stats['non_relocation_difference_offsets'][0] == 67):
            raise AssertionError()
        print('drop miss', hex(dest), size, digest(f[1]), stats['non_relocation_difference_offsets'])
        return
    if not (stats['relocation_qualified']):
        raise AssertionError()
    print('qualified', hex(dest), stats['raw_equal_bytes'], size, digest(f[1]))
    if dest == U64:
        if not ('deserialize_u64' in f[0]):
            raise AssertionError()
    if dest == UNIT:
        if not ('UnitVisitor' in f[0]):
            raise AssertionError()
    if dest in (0x3fbb170, 0x3f7f820):
        idx = 2 if dest == 0x3fbb170 else 1
        off, k, sym, add = f[2][idx]
        if not ((k, add) == (4, -4)):
            raise AssertionError()
        call(t, dest, off-1, TAG)
        owner, tag = orders.linked(objects, o, sym)
        if not (orders.compare(t, TAG, tag)['relocation_qualified']):
            raise AssertionError()
        if not ('visit_str' in tag[0] and len(tag[1]) == 319):
            raise AssertionError()
        if not (bindings(TAG, t.read(TAG, 319), tag[2])[5] == 0x6476120):
            raise AssertionError()
        orders.check_data(t, symbols, owner, tag[2][5][2], 0x6476120)


def row(t, frames, objects, negative, symbols, a, offset):
    tags = ('AbstractionKind', '11Deserialize11deserializeQ', 'StrRead') if a == ENUM else (
        'AbstractionKind', 'deserialize_seq', 'BTreeSet')
    def candidate(objs):
        match, = [(o, f) for o in objs for f in o.funcs
                  if all(tag in f[0] for tag in tags) and len(f[1]) == t.fde[a]-a]
        return match
    obj, fn = candidate(objects)
    neg, ctrl = candidate(negative)
    name, body, fields, _, _ = fn
    code = t.read(a, t.fde[a]-a)
    if not (bindings(a, code, fields) == DESTS[a]):
        raise AssertionError()
    stats = orders.compare(t, a, fn)
    if not (stats['relocation_qualified'] and not census.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    table = unwind(t, frames[a], obj, fn)
    wrong = orders.compare(t, a, ctrl)
    if a == ENUM:
        if not (wrong['relocation_qualified']):
            raise AssertionError()
        if not ([x for x, _, s, _ in ctrl[2] if 'deserialize_i64' in reference(neg, s)] == [0x1a5]):
            raise AssertionError()
    else:
        if not (wrong['non_relocation_difference_offsets'][0] == 371):
            raise AssertionError()
        _, _, s, add = ctrl[2][1]
        if not ([x == y for x, y in jump(t, neg, ctrl, a, s, add, 0x7bf9f8)] == [True]*3+[False]):
            raise AssertionError()
        for tag in ('User', 'CValidator'):
            owner, caller = orders.pick(objects, 'AbstractionKind', tag, 'visit_map', 'Rows')
            if not (orders.compare(t, PARENT, caller)['non_relocation_difference_offsets'][0] == 177):
                raise AssertionError()
            if not (caller[2][2][0] == 0x170 and reference(owner, caller[2][2][2]) == name):
                raise AssertionError()
    print('signed Pdi', hex(a), digest(ctrl[1]), wrong['relocation_qualified'])
    names = []
    for (x, k, s, add), dest in zip(fields, DESTS[a], strict=True):
        label = reference(obj, s)
        names.append(label)
        if not (add == (28 if dest == 0x7b387c else -4) and body[x:x+4] == bytes(4)):
            raise AssertionError()
        if k == 2:
            if dest in TABLES:
                arms = jump(t, obj, fn, a, s, add, dest)
                if not (all(p == q for p, q in arms)):
                    raise AssertionError()
            else:
                data(t, objects, symbols, obj, s, dest)
        elif k == 9:
            ptr, tag = orders.GOTS[dest]
            if not (t.rel[dest] == ptr and tag in label):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (k == 4 and label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (k == 4):
                raise AssertionError()
            helper(t, objects, symbols, obj, s, dest)
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        if not (bindings(a, bad, fields) != DESTS[a]):
            raise AssertionError()
    for bad in (t.read(a+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
    rels = census.rows_for(fn)
    for r in rels:
        del r['symbol']
    parent, site = (SET, SET+0x12c) if a == ENUM else (PARENT, PARENT+0x16f)
    call(t, parent, site-parent, a)
    print(hex(a), hex(t.fde[a]), stats['raw_equal_bytes'], len(body), stats['equal_non_relocation_bytes'], len(fields))
    return body, dict(**frames[a], component='exchange' if a == ENUM else 'foundation',
                      dependency=None if a == ENUM else 'vendored-crates',
                      symbol=census.demangle([name])[0], mangled=name, offset=offset,
                      relocations=rels, names=names, caller=parent, site=site,
                      exception_table=table, bindings=DESTS[a], body_sha256=digest(body),
                      target_body_sha256=digest(code), **stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    if not (rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r['start'] in DESTS}
    objects, negative = load(args.dirs, 'evm.evm.*.rcgu.o')
    symbols = {s.name: (o, s) for o in objects for s in o.st.iter_symbols()
               if s.name and isinstance(s['st_shndx'], int)}
    pool, records = b'', []
    for a in DESTS:
        body, record = row(t, frames, objects, negative, symbols, a, len(pool))
        pool += body
        records.append(record)
    doc = dict(target_sha256=census.SHA, windows_total=len(records), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in records), windows=records)
    for name, blob in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if not ((HERE / name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
