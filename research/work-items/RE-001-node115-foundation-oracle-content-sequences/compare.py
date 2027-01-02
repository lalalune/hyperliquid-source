"""RE-001 #3906. Cross-check the paired Content forms with one local value model."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-foundation-oracle-scalar')
sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

spec = importlib.util.spec_from_file_location('oracle', BASE / 'census.py')
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)

SEQ = BASE.parent / 'RE-001-foundation-oracle-seq'
MAP = BASE.parent / 'RE-001-node115-foundation-oracle-content-entries'
PLAN = {
    # Sequence caller, map caller, map entry, earlier sequence, error, key, value, invalid type
    0x3b7be70: (0x37818f0, 0x3753c40, 0x3b75180, 0x21e70d0,
                0x45a8f80, 0x3976ba0, 0x39a50a0, 0x3b676e0),
    0x3b7fc90: (0x376e230, 0x3737b00, 0x3b74a40, 0x21ea740,
                0x2f7fe90, 0x3977330, 0x39afe30, 0x3b67750),
}
GOT = {0x64df4a0: (0x635de30, '_rjem_sdallocx'), 0x64df520: (0x1681da0, 'panic_const_add_overflow'),
       0x64df4c0: (0x1680cab, 'panic_in_cleanup')}


def data(t, obj, sym, dest, objects):
    sec, pos, _ = obj.referent(sym, 0)
    if not (pos == 0):
        raise AssertionError()
    b = obj.bytes(sec)
    if dest == 0x6473fb8:
        ptr, n, line, col = struct.unpack('<QQII', b)
        if not ((ptr, line, col) == (0, 1575, 21)):
            raise AssertionError()
        if not (struct.unpack('<QQII', t.read(dest, 24)) == (0, 61, line, col)):
            raise AssertionError()
        kind, path, add = obj.relocs[sec][0]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        idx, start, _ = obj.referent(path, 0)
        if not (obj.bytes(idx)[start:start+n].endswith(b'/src/private/de.rs')):
            raise AssertionError()
        if not (t.read(t.rel[dest], 61).endswith(b'/src/private/de.rs')):
            raise AssertionError()
        print('src/private/de.rs', line, col)
        return
    shape, method, tag = {0x646f658: ((0, 0, 1, 0), 0x38db600, 'TupleVisitor'),
                          0x6473b80: ((0, 8, 8, 0), 0x5c4ef80, 'ExpectedInSeq')}[dest]
    if not (b == struct.pack('<4Q', *shape) == t.read(dest, 32)):
        raise AssertionError()
    if not ([i for i in range(32) if dest+i in t.rel] == list(obj.relocs[sec]) == [24]):
        raise AssertionError()
    k, fmt, add = obj.relocs[sec][24]
    if not ((k, add, t.rel[dest+24]) == (1, 0, method)):
        raise AssertionError()
    if not (tag in fmt.name and 'Expected3fmt' in fmt.name):
        raise AssertionError()
    hit, = oracle.m.child(t, objects, fmt.name, method)
    if not (hit[-1]):
        raise AssertionError()
    print(hex(dest), b.hex(), hex(method), hit, fmt.name)


def bound(a, code, rows):
    return [a+r['offset']+4+struct.unpack_from('<i', code, r['offset'])[0] for r in rows]


def call(t, pc, dest):
    if not (t.read(pc, 5) == b'\xe8'+struct.pack('<i', dest-pc-5)):
        raise AssertionError()
    print(hex(pc), t.read(pc, 5).hex(), hex(dest))


def compare(t, frames, dirs):
    objects = []
    for pattern in ([f'map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o' for i in range(6)]
                    + ['map_rows_bin.serde-*.serde.*-cgu.0.rcgu.o.rcgu.o']):
        (p,), (q,) = (list(d.glob(pattern)) for d in dirs)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print('equal object', digest(p.read_bytes()))
        objects.append(census.Obj(p))
    obj = objects[1]
    pairs = {r['start']: r for r in json.loads((SEQ/'census.json').read_bytes())['records']}
    entries = {r['start']: r for r in json.loads((MAP/'census.json').read_bytes())['windows']}
    pool, rows, seen = b'', [], {}
    for a, (sc, mc, entry, old, err, key, val, invalid) in PLAN.items():
        mp = a == 0x3b7fc90
        for parent, dest in [(sc, a), (mc, entry)]:
            site = parent+0xbb
            builder = parent+(0x1c8 if mp else 0x1bf)
            if not (parent < site < builder <= t.fde[parent]-5):
                raise AssertionError()
            if not (t.read(parent+(38 if mp else 43), 7) == bytes.fromhex('4881fa24490000')):
                raise AssertionError()
            if not (t.read(parent+64, 4) == bytes.fromhex('4c6bfb38')):
                raise AssertionError()
            call(t, site, dest)
            call(t, builder, 0x3cbcfb0)
        seeds = []
        for dest, h in [(entry, entries[entry]['body_sha256']), (a, pairs[old]['source_body_sha256'])]:
            fn, = [f for f in obj.funcs if digest(f[1]) == h]
            if not ('ReferenceOracleScalar' in fn[0] and 'UnvalidatedReferenceOracleConfigChange' in fn[0]):
                raise AssertionError()
            seeds.append(fn)
            code = t.read(dest, t.fde[dest]-dest)
            if not (not census.operand_check(t, obj, fn, dest)[1]):
                raise AssertionError()
            stats = census.byte_progress.compare(fn[1], code, census.rows_for(fn))
            if not (stats['relocation_qualified']):
                raise AssertionError()
            table = unwind(t, frames[dest], obj, fn)
            print(hex(dest), len(code), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], table)
            if dest == entry:
                if not (bound(dest, code, census.rows_for(fn)) == entries[entry]['bindings']):
                    raise AssertionError()
        for child in (key, val):
            size = t.fde[child]-child
            f, = [f for f in obj.funcs if len(f[1]) == size and 'ReferenceOracle' in f[0]
                  and any(s.name == f[0] for _, _, s, _ in fn[2])
                  and census.byte_progress.compare(f[1], t.read(child, size),
                                                   census.rows_for(f))['relocation_qualified']]
            if not (not census.operand_check(t, obj, f, child)[1]):
                raise AssertionError()
            print('shared local definition', hex(child), f[3], digest(f[1]), unwind(t, frames[child], obj, f))
            for addr, seed in zip((entry, a), seeds, strict=True):
                x, = [x for x, k, s, add in seed[2] if s.name == f[0] and k == 4 and add == -4
                      and (s['st_shndx'], s['st_value']) == (f[3], f[4])]
                call(t, addr+x-1, child)
        symbol, body, fields, _, _ = fn
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        dests = [0x646f658, err, 0x3d63760, key, val, 0x3d63760, 0x646f658, invalid,
                 0x6473b80, err, 0x64df4a0, 0x6473fb8, 0x64df520, 0x64df4a0, 0x63f0a50,
                 0x3b62630, 0x64df4c0, 0x3d63760, 0x63f0a50, 0x64df4c0]
        if not (bound(a, code, rels) == dests):
            raise AssertionError()
        prior = t.read(old, len(code))
        if not (census.byte_progress.compare(body, prior, rels)['relocation_qualified']):
            raise AssertionError()
        diff = [i for i, (d, e) in enumerate(zip(dests, bound(old, prior, rels), strict=True)) if d != e]
        print('different bindings from', hex(old), diff)
        if not (diff == [*range(10), 11, 15, 17]):
            raise AssertionError()
        names = []
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            n = sym.name or obj.sections[sym['st_shndx']].name
            if not (seen.setdefault(n, dest) == dest and add == -4):
                raise AssertionError()
            names.append(n)
            if not (body[off:off+4] == bytes(4)):
                raise AssertionError()
            if kind == 2:
                data(t, obj, sym, dest, objects)
            elif kind == 9:
                va, tag = GOT[dest]
                if not (tag in n and t.rel[dest] == va in t.fde):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (kind == 4 and n == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (kind == 4 and dest in t.fde):
                    raise AssertionError()
                hits = oracle.m.child(t, objects if sym.name else [obj], n, dest)
                if not (hits and all(h[-1] for h in hits)):
                    raise AssertionError()
                print('helper', hex(dest), hits)
            bad = bytearray(code)
            bad[off] ^= 1
            if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
                raise AssertionError()
            if not (bound(a, bad, rels) != dests):
                raise AssertionError()
        for wrong in [t.read(a+1, len(code)), bytes([code[0]^1])+code[1:]]:
            if not (not census.byte_progress.compare(body, wrong, rels)['relocation_qualified']):
                raise AssertionError()
        print('bindings', list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=census.demangle([symbol])[0], mangled=symbol, offset=len(pool),
                         relocations=rels, names=names, caller=sc, site=sc+0xbb, exception_table=table,
                         bindings=dests, body_sha256=digest(body), target_body_sha256=digest(code), **stats))
        pool += body
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 2):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    if not (rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r["start"] in {*PLAN, *(p[i] for p in PLAN.values() for i in (2, 5, 6))}}
    pool, rows = compare(t, frames, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, LSDA, shift, bit flip and all displacement controls')
