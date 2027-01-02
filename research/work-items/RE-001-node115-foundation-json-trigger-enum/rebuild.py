"""RE-001 #3906. Cross-check four direct L1Map callees, including their variant selection."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import GOT, bindings, call, census, digest, eh_frame_records, load, rebuild, reference, unwind

COPY, IO, RESUME, CLEANUP = 0x64df508, 0x3025e80, 0x63f0a50, 0x64df4c0
UNIT, TAG, NAMES = 0x3fb9d40, 0x3f7ec50, 0x646e2d0
RMP = {
    0x2f3aaa0: ('SpotMarket', 0x3738b00, 0x38b2dd0, 0x30480b0, 0x30c99e0),
    0x2f3b480: ('PerpMarket', 0x374a4c0, 0x38b2ed0, 0x32e8ad0, 0x304a010),
}
JSON = {
    0x38d1e20: ('SpotMarket', 0x3765100, 0x408fc50, 0x4086e20, 0x38fe000, 0x4068410),
    0x38d2260: ('PerpMarket', 0x373f1e0, 0x40f9950, 0x40bf270, 0x38fdfc0, 0x3fe29b0),
}
TAGS = {
    UNIT: ([0x3ef1a90, 0x64e08f8, NAMES, 0x45a8fe0, 0x4671240, 0x647ef38,
            0x3ef2ab0, 0x647dd08, 0x64df520], [189, 198]),
    TAG: ([0x64e08f8, 0x3ef1a90, NAMES, 0x45a8fe0, 0x4671240, 0x647dd08, 0x64df520],
          [181, 203]),
}
GOTS = {**GOT, 0x64e0900: (0x5c54bd0, 'invalid_type')}
STRINGS = {NAMES: [b's', b't'], 0x647dd78: [b'newtype variant'],
           0x648bfd8: [b'c', b'core', b't', b'trigger'], 0x646e858: [b'a', b'b', b'c', b'r']}
MISSES = {0x3328470: (1768, 1769, 'FieldVisitor'), 0x3ef1a90: (207, 102, 'peek_error'),
          0x3ef3450: (207, 71, '5error'),
          0x4086e20: (3891, 3923, 'TrailingStopOrder'), 0x40bf270: (3891, 3923, 'TrailingStopOrder')}


def pick(objects, *tags):
    hit, = [(o, f) for o in objects for f in o.funcs if all(k in f[0] for k in tags)]
    return hit


def definition(symbols, obj, sym, add=0):
    if not obj.referent(sym, add):
        obj, sym = symbols[sym.name]
    i, offset, n = obj.referent(sym, add)
    return obj, i, obj.bytes(i)[offset:offset+n if n else None]


def check_data(t, symbols, obj, sym, dest):
    obj, i, b = definition(symbols, obj, sym)
    rel = obj.relocs[i]
    if dest in (0x646ec50, 0x646f3d0):
        path, before, after, col = ((b'/src/read.rs', 597, 570, 9) if dest == 0x646ec50
                                   else (b'/src/de.rs', 1882, 1882, 17))
        zero, size, line, column = struct.unpack('<QQII', b)
        if not ((zero, line, column) == (0, before, col)):
            raise AssertionError()
        k, s, add = rel[0]
        if not (k == 1 and definition(symbols, obj, s, add)[2][:size].endswith(path)):
            raise AssertionError()
        zero, n, line, column = struct.unpack('<QQII', t.read(dest, 24))
        if not ((zero, line, column) == (0, after, col)):
            raise AssertionError()
        if not (t.read(t.rel[dest], n).endswith(b'/serde_json'+path)):
            raise AssertionError()
        print(hex(dest), path, size, before, n, after, col)
        return
    if not (b == t.read(dest, len(b))):
        raise AssertionError()
    if not (sorted(rel) == [x for x in range(len(b)) if dest+x in t.rel]):
        raise AssertionError()
    if dest == 0x647b348:
        if not (b == struct.pack('<4Q', 0, 16, 8, 0) and list(rel) == [24]):
            raise AssertionError()
        k, s, add = rel[24]
        if not ((k, add, t.rel[dest+24]) == (1, 0, 0x5c4f180) and 'Expected3fmt' in s.name):
            raise AssertionError()
        if not (0x5c4f180 in t.fde):
            raise AssertionError()
        return
    if dest in (0x7d2903, 0x7a1538, 0x4530a0):
        if not (b == {0x7d2903: b'TriggerOrder', 0x7a1538: b'TrailingStopOrder',
                     0x4530a0: b'UntriggeredOrder'}[dest]):
            raise AssertionError()
        print(hex(dest), b)
        return
    if dest in (0x648f540, 0x64622f0):
        if not (b == struct.pack('<3Q', 0, 27, 37)):
            raise AssertionError()
        texts = [b'failed to fill whole buffer']
    else:
        texts = STRINGS[dest]
        if not (len(b) == 16*len(texts)):
            raise AssertionError()
    if not (sorted(rel) == list(range(0, 16*len(texts), 16))):
        raise AssertionError()
    for x, value in zip(sorted(rel), texts, strict=True):
        k, s, add = rel[x]
        if not (k == 1 and struct.unpack_from('<Q', b, x+8)[0] == len(value)):
            raise AssertionError()
        if not (definition(symbols, obj, s, add)[2][:len(value)] == value == t.read(t.rel[dest+x], len(value))):
            raise AssertionError()
        print(hex(dest+x), hex(t.rel[dest+x]), value)


def linked(objects, o, sym):
    return pick_exact(objects if sym.name else [o], reference(o, sym))


def pick_exact(objects, name):
    hit, = [(obj, f) for obj in objects for f in obj.funcs if f[0] == name]
    return hit


def compare(t, a, fn):
    n = t.fde[a]-a
    if not (len(fn[1]) == n):
        raise AssertionError()
    return census.byte_progress.compare(fn[1], t.read(a, n), census.rows_for(fn))


def row(t, frames, objects, negative, symbols, a, spec, offset):
    rmp = a in RMP
    market, parent = spec[:2]
    if rmp:
        visitor, trigger, trailing = spec[2:]
        dests = [0x648f540, 0x3328470, 0x30479b0, 0x64622f0, 0x3047d30, COPY, COPY, IO,
                 visitor, IO, RESUME, CLEANUP]
        role, site = 'deserialize_enum', 0x112
        call(t, a, 0x294, visitor)
    else:
        trigger, trailing, drop, core = spec[2:]
        dests = [0x3ef1a90, UNIT, 0x647dd78, 0x647b348, 0x64e0900, TAG, 0x7d2903,
                 0x648bfd8, trigger, COPY, 0x3ef3450, drop, 0x7a1538, 0x646e858, trailing,
                 COPY, COPY, COPY, 0x3ef3450, 0x646ec50, 0x64df520, 0x646f3d0, 0x64df848,
                 0x646f3d0, 0x64df520, 0x646ec50, 0x64df520, 0x38f7480, drop, RESUME, CLEANUP]
        role, site = '11Deserialize11deserializeQ', 0x12d
        call(t, trigger, 0x2c7, core)
        call(t, trailing, 0x3b6, core)
        call(t, a, 0x19f, trigger)
        call(t, a, 0x2ac, trailing)
    call(t, parent, site, a)
    tags = ('UntriggeredOrder', market, role)
    obj, fn = pick(objects, *tags)
    ctrl_obj, ctrl = pick(negative, *tags)
    name, body, fields, _, _ = fn
    code = t.read(a, t.fde[a]-a)
    if not (len(code) == (710 if rmp else 1073)):
        raise AssertionError()
    stats = compare(t, a, fn)
    if not (stats['relocation_qualified'] and not census.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    if not (bindings(a, code, fields) == dests):
        raise AssertionError()
    table = unwind(t, frames[a], obj, fn)
    source, caller = pick(objects, '4Rows', 'UntriggeredOrder', market, 'visit_map')
    index = 6 if rmp else 3
    if not (reference(source, caller[2][index][2]) == name):
        raise AssertionError()
    print('caller miss', hex(parent), len(caller[1]), t.fde[parent]-parent)
    if rmp:
        if not (len(ctrl[1]) == 656):
            raise AssertionError()
        drops = [linked(negative, ctrl_obj, s)[1] for _, _, s, _ in ctrl[2]
                 if 'std2io5error5Error' in reference(ctrl_obj, s)]
        if not (drops and all(len(f[1]) == 206 for f in drops)):
            raise AssertionError()
        print('no vtable', digest(ctrl[1]), len(ctrl[1]), len(drops[0][1]))
        for idx, va in [(4, 0x4530a0), (5, NAMES)]:
            pos = parent+site-(11 if idx == 4 else 4)
            if not (pos+4+struct.unpack('<i', t.read(pos, 4))[0] == va):
                raise AssertionError()
            check_data(t, symbols, source, caller[2][idx][2], va)
    else:
        if not (ctrl[1] == body):
            raise AssertionError()
    names = []
    for idx, ((x, k, s, add), dest) in enumerate(zip(fields, dests, strict=True)):
        label = reference(obj, s)
        names.append(label)
        if not (add == -4 and body[x:x+4] == bytes(4)):
            raise AssertionError()
        if k == 2:
            check_data(t, symbols, obj, s, dest)
        elif k == 9:
            if dest == COPY:
                if not (label == 'memcpy'):
                    raise AssertionError()
            else:
                va, role = GOTS[dest]
                if not (t.rel[dest] == va in t.fde and role in label):
                    raise AssertionError()
        else:
            if not (k == 4):
                raise AssertionError()
            if dest == RESUME:
                if not (label == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                child_obj, child = linked(objects, obj, s)
                n = t.fde[dest]-dest
                if dest in MISSES:
                    small, large, role = MISSES[dest]
                    if not ((len(child[1]), n) == (small, large) and role in label):
                        raise AssertionError()
                    if role == 'TrailingStopOrder':
                        if not (market in label):
                            raise AssertionError()
                    print('miss', hex(dest), small, large, digest(child[1]))
                else:
                    result = compare(t, dest, child)
                    if not (result['relocation_qualified']):
                        raise AssertionError()
                    targets = bindings(dest, t.read(dest, n), child[2])
                    print('qualified', hex(dest), result['raw_equal_bytes'], n, digest(child[1]))
                    if dest in TAGS:
                        expected, changes = TAGS[dest]
                        if not (targets == expected):
                            raise AssertionError()
                        check_data(t, symbols, child_obj, child[2][targets.index(NAMES)][2], NAMES)
                        bad = linked(negative, ctrl_obj, ctrl[2][idx][2])[1]
                        if not (compare(t, dest, bad)['non_relocation_difference_offsets'] == changes):
                            raise AssertionError()
                        if not (bytes(bad[1][i] for i in changes) == b'ts'):
                            raise AssertionError()
                        if not (bytes(child[1][i] for i in changes) == b'st'):
                            raise AssertionError()
                        print('reversed tags', hex(dest), digest(bad[1]), changes)
                    elif rmp and dest == visitor:
                        if not (market in label and targets == [0x3328470, trailing, trigger, COPY, COPY]):
                            raise AssertionError()
                        if not ('TrailingStopOrder' in reference(child_obj, child[2][1][2])):
                            raise AssertionError()
                        if not ('TriggerOrder' in reference(child_obj, child[2][2][2])):
                            raise AssertionError()
                    elif rmp and dest == IO:
                        if not ('std2io5error5Error' in label):
                            raise AssertionError()
                    elif rmp:
                        if not ('newtype_variant_seed' in label):
                            raise AssertionError()
                        if not (('TrailingStopOrder' if idx == 2 else 'TriggerOrder') in label):
                            raise AssertionError()
                    elif dest == trigger:
                        if not (market in label and 'TriggerOrder' in label):
                            raise AssertionError()
                    elif dest == 0x38f7480:
                        if not ('serde_json5error5Error' in label):
                            raise AssertionError()
                    elif dest == drop:
                        if not ('OrderCore' in label):
                            raise AssertionError()
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        if not (bindings(a, bad, fields) != dests):
            raise AssertionError()
    first, second = (7, 9) if rmp else (11, 28)
    if not (names[first] == names[second]):
        raise AssertionError()
    if rmp:
        for position in (0x1af, 0x1cd, 0x284):
            if not (code[position:position+3] == bytes.fromhex('83f801')):
                raise AssertionError()
    else:
        if not (code[0x11f:0x12c] == bytes.fromhex('85c0745e83f8020f8562010000')):
            raise AssertionError()
    for bad in (t.read(a+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
    rels = census.rows_for(fn)
    for r in rels:
        del r['symbol']
    print(hex(a), stats['raw_equal_bytes'], len(body), stats['equal_non_relocation_bytes'], len(fields))
    record = dict(**frames[a], component='foundation' if rmp else 'orderbook',
                  dependency='vendored-crates' if rmp else None, symbol=census.demangle([name])[0],
                  mangled=name, offset=offset, relocations=rels, names=names, caller=parent,
                  site=parent+site, exception_table=table, bindings=dests, body_sha256=digest(body),
                  target_body_sha256=digest(code), **stats)
    return body, record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=6, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 6):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    elf = rebuild.Target()
    if not (elf.plt_import(RESUME) == '_Unwind_Resume' and elf.imports[COPY] == 'memcpy'):
        raise AssertionError()
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r['start'] in RMP | JSON}
    pool, records = b'', []
    for plan, dirs in [(RMP, args.dirs[:3]), (JSON, args.dirs[3:])]:
        objects, negative = load(dirs, 'trigger.trigger.*.rcgu.o')
        symbols = {s.name: (o, s) for o in objects for s in o.st.iter_symbols()
                   if s.name and isinstance(s['st_shndx'], int)}
        for a, spec in plan.items():
            body, record = row(t, frames, objects, negative, symbols, a, spec, len(pool))
            pool += body
            records.append(record)
        x, y = records[-2:]
        if not (x['mangled'] != y['mangled'] and x['body_sha256'] == y['body_sha256']):
            raise AssertionError()
        changes = [i for i, (p, q) in enumerate(zip(x['bindings'], y['bindings'], strict=True)) if p != q]
        if not (changes == ([8] if plan is RMP else [8, 11, 14, 28])):
            raise AssertionError()
        for want, other in [(x, y), (y, x)]:
            src = pool[want['offset']:want['offset']+len(body)]
            sibling = t.read(other['start'], len(body))
            if not (census.byte_progress.compare(src, sibling, want['relocations'])['relocation_qualified']):
                raise AssertionError()
            relocated = [other['start']+r['offset']+4+struct.unpack_from('<i', sibling, r['offset'])[0]
                         for r in want['relocations']]
            if not (relocated == other['bindings'] and relocated != want['bindings']):
                raise AssertionError()
        print('sibling binding differences', changes)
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
