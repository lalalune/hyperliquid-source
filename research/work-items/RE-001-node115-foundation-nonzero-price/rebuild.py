"""RE-001 #3906. Bind the signed MessagePack price reader to both map families."""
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

A, PARENT, SLOT = 0x33ed210, 0x373fab0, 0x64e2578
TABLE = 0x7718c4
DESTS = [TABLE, 0x3816df0, 0x3822010, 0x64622f0, 0x37e2600, 0x37d3ac0,
         0x646c070, 0x64dfed0, 0x452a050, 0x446a6b, 0x3046740]


def check_frame(t, frame, obj, fn):
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    loc, = [x for x, (k, s, add) in obj.relocs[i].items()
            if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc-8
    cie = start+4-struct.unpack_from('<I', raw, start+4)[0]
    if not (frame['lsda'] is None):
        raise AssertionError()
    if not (raw[cie:cie+24] == t.read(frame['cie'], 24)):
        raise AssertionError()
    if not (struct.unpack_from('<I', raw, start)[0] == 96):
        raise AssertionError()
    src = raw[start:start+100]
    elf = t.read(frame['fde'], 100)
    if not (src[:4] == elf[:4] and src[12:] == elf[12:]):
        raise AssertionError()
    if not (frame['fde']+4-struct.unpack_from('<I', elf, 4)[0] == frame['cie']):
        raise AssertionError()
    if not (frame['fde']+8+struct.unpack_from('<i', elf, 8)[0] == A):
        raise AssertionError()
    print('CIE', raw[cie:cie+24].hex(), 'FDE', src.hex(), elf.hex())


def check_table(t, obj, fn, sym):
    i, base, _ = obj.referent(sym, 0)
    rel = obj.relocs[i]
    if not (base == 0 and sorted(rel) == list(range(0, 132, 4))):
        raise AssertionError()
    arms = {}
    for off, (kind, label, delta) in sorted(rel.items()):
        if not (kind == 2 and label['st_shndx'] == fn[3]):
            raise AssertionError()
        dest = TABLE+struct.unpack('<i', t.read(TABLE+off, 4))[0]
        if not (dest == A+label['st_value']+delta-off-fn[4] and A <= dest < t.fde[A]):
            raise AssertionError()
        arms[0xc0+off//4] = dest
    print('dispatch', ' '.join(f'{k:02x}:{v:07x}' for k, v in arms.items()))
    if not ([arms[i] for i in range(0xcc, 0xd4)] == [
        0x33ed308, 0x33ed391, 0x33ed2d5, 0x33ed473, 0x33ed413, 0x33ed352, 0x33ed29b, 0x33ed444]):
        raise AssertionError()
    if not (arms[0xe0] == 0x33ed33d):
        raise AssertionError()
    if not (t.read(arms[0xe0]+8, 4) == bytes.fromhex('480fbec1')):
        raise AssertionError()
    if not (t.read(0x33ed4bd, 5) == bytes.fromhex('4885d27e46')):
        raise AssertionError()
    if not (t.read(0x33ed4c6, 3) == bytes.fromhex('c60709')):
        raise AssertionError()


def check_child(t, objs, obj, s, dest, tag):
    o, f = orders.linked(objs, obj, s)
    stats = orders.compare(t, dest, f)
    if not (tag in f[0] and stats['relocation_qualified']):
        raise AssertionError()
    print(hex(dest), tag, len(f[1]), stats['raw_equal_bytes'], digest(f[1]))
    return o, f


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 2):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    paths = [census.objects(d / 'x86_64-unknown-linux-gnu/release/deps', 'map_rows') for d in args.dirs]
    objs = []
    if not (len(paths[0]) == 10):
        raise AssertionError()
    for src, repeat in zip(*paths, strict=True):
        if not (src.name == repeat.name and not src.samefile(repeat)):
            raise AssertionError()
        if not (src.read_bytes() == repeat.read_bytes()):
            raise AssertionError()
        print('equal', src.name, digest(src.read_bytes()))
        objs.append(census.Obj(src))
    serde = [census.Obj(p) for p in paths[0][0].parent.glob('map_rows_bin-*.serde_core-*.rcgu.o.rcgu.o')]
    symbols = {s.name: (o, s) for o in objs+serde for s in o.st.iter_symbols()
               if s.name and isinstance(s['st_shndx'], int)}
    obj, fn = orders.pick(objs, 'any_num', 'NonZeroVisitor', 'NonZerox')
    name, body, fields, _, _ = fn
    if not (len(body) == 865 and 'NonZero<i64>' in census.demangle([name])[0]):
        raise AssertionError()
    code = t.read(A, 865)
    stats = orders.compare(t, A, fn)
    if not (stats['relocation_qualified'] and not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    if not (bindings(A, code, fields) == DESTS):
        raise AssertionError()
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    check_frame(t, frame, obj, fn)
    if not (t.rel[SLOT] == A):
        raise AssertionError()
    for parent in (PARENT, 0x27ccc70, 0x279c010):
        site, = [pc for pc in range(parent, t.fde[parent]-5)
                 if t.read(pc, 6) == b'\xff\x15'+struct.pack('<i', SLOT-pc-6)]
        print(hex(parent), hex(site), hex(SLOT), hex(A))
        if parent == PARENT:
            if not (site == 0x373fc21):
                raise AssertionError()
    names = []
    for (x, k, s, add), dest in zip(fields, DESTS, strict=True):
        name_ref = reference(obj, s)
        names.append(name_ref)
        if not (add == -4 and body[x:x+4] == bytes(4)):
            raise AssertionError()
        if dest == TABLE:
            if not (k == 2):
                raise AssertionError()
            check_table(t, obj, fn, s)
        elif dest == 0x64622f0:
            if not (k == 2):
                raise AssertionError()
            orders.check_data(t, symbols, obj, s, dest)
        elif dest == 0x646c070:
            owner, i, buf = orders.definition(symbols, obj, s)
            if not (k == 2 and buf == t.read(dest, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
                raise AssertionError()
            if not (list(owner.relocs[i]) == [24]):
                raise AssertionError()
            kind, fmt, delta = owner.relocs[i][24]
            if not ((kind, delta, t.rel[dest+24]) == (1, 0, 0x38db880)):
                raise AssertionError()
            o, child = check_child(t, objs, owner, fmt, 0x38db880, 'Expected3fmt')
            if not (bindings(0x38db880, t.read(0x38db880, 25), child[2]) == [0x9451a0]):
                raise AssertionError()
            if not (orders.definition(symbols, o, child[2][0][2])[2] == t.read(0x9451a0, 13) == b'a nonzero i64'):
                raise AssertionError()
        elif dest == 0x446a6b:
            if not (k == 2):
                raise AssertionError()
            if not (orders.definition(symbols, obj, s)[2] == t.read(dest, 31) == b'\x0finvalid value: \xc0\x0b, expected \xc0\x00'):
                raise AssertionError()
        elif dest == 0x64dfed0:
            if not (k == 9 and t.rel[dest] == 0x5c4f380 and 'Unexpected' in name_ref):
                raise AssertionError()
            if not (t.rel[dest] in t.fde):
                raise AssertionError()
        else:
            tags = {0x3816df0: 'visit_f32', 0x3822010: 'visit_f64', 0x37e2600: 'visit_unit',
                    0x37d3ac0: 'visit_bool', 0x452a050: 'Display3fmt', 0x3046740: 'custom'}
            if not (k == (2 if dest == 0x452a050 else 4)):
                raise AssertionError()
            check_child(t, objs, obj, s, dest, tags[dest])
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != DESTS):
            raise AssertionError()
    for site, bit in [(A, 1), (0x33ed425, 8), (0x33ed436, 1), (0x33ed4c0, 2)]:
        bad = bytearray(code)
        bad[site-A] ^= bit
        if not (not census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
    if not (not census.byte_progress.compare(body, t.read(A+1, 865), census.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    rels = census.rows_for(fn)
    for r in rels:
        del r['symbol']
    print(hex(A), stats['raw_equal_bytes'], len(body), stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=0x373fc21,
               bindings=DESTS, body_sha256=digest(body), target_body_sha256=digest(code), **stats)
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if not ((HERE / name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()


if __name__ == "__main__":
    main()
