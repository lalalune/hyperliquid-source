"""RE-001 #3906. Resolve two Content map entry readers from their lane callers."""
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

DROP, LOC, OVERFLOW, PANIC, RESUME = 0x3b62630, 0x6473b50, 0x64df520, 0x64df4c0, 0x63f0a50
TAIL = [LOC, OVERFLOW, DROP, PANIC, DROP, DROP, RESUME, PANIC]
PLAN = {
    0x3b74a40: (0x3737b00, 0x3737bbb, 0x21e6a90, [0x3977330, 0x39afe30, DROP] + TAIL),
    0x3b75180: (0x3753c40, 0x3753cfb, 0x21e6e40, [0x3976ba0, DROP, 0x39a50a0] + TAIL),
}


def trace(t):
    def lea(site, dest):
        b = t.read(site, 7)
        if not (b[:2] == b'\x48\x8d' and b[2] & 0xc7 == 5):
            raise AssertionError()
        if not (site + 7 + struct.unpack_from('<i', b, 3)[0] == dest):
            raise AssertionError()
        print(hex(site), b.hex(), hex(dest))

    for site in (0x39aff5c, 0x39a51ba):
        lea(site, 0x6473298)
    text = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    if not (t.rel[0x6473298] == 0x7af8ce and t.read(0x7af8ce, len(text)) == text):
        raise AssertionError()
    for site in (0x39b00b0, 0x39a5315):
        lea(site, 0x6492c28)
    for i, name in enumerate(b'mnrkc'):
        slot = 0x6492c28 + 16*i
        if not (t.read(slot+8, 8) == struct.pack('<Q', 1)):
            raise AssertionError()
        if not (t.read(t.rel[slot], 1) == bytes([name])):
            raise AssertionError()
        print(hex(slot), hex(t.rel[slot]), chr(name))
    for a, (caller, pc, _, _) in PLAN.items():
        if not (caller <= pc <= t.fde[caller]-5):
            raise AssertionError()
        if not (t.read(pc, 5) == b'\xe8' + struct.pack('<i', a-pc-5)):
            raise AssertionError()
        bound = struct.pack('<I', (1 << 20)//56)
        clamp = b'\x48\x81\xfa' + bound + b'\xbb' + bound + b'\x48\x0f\x42\xda'
        if not (t.read(caller, pc-caller).count(clamp) == 1):
            raise AssertionError()
        print(hex(caller), clamp.hex(), hex(pc), t.read(pc, 5).hex(), hex(a))


def bindings(a, code, rels):
    return [a+r['offset']+4+struct.unpack_from('<i', code, r['offset'])[0] for r in rels]


def load(path, count):
    files = sorted(path.glob('map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o'))
    if not (len(files) == count):
        raise AssertionError()
    return files


def compare(t, frames, paths):
    objects = []
    groups = [load(p, 8) for p in paths[:2]]
    for group, root in zip(groups, paths[:2]):
        unit, = root.glob('map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.12.rcgu.o.rcgu.o')
        group.append(unit)
    for p, q in zip(*groups, strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print('equal object', digest(p.read_bytes()))
        objects.append(census.Obj(p))
    controls = [census.Obj(p) for p in load(paths[2], 6)]
    seen, rows, pool = {}, [], b''
    for a, (caller, pc, canonical, dests) in PLAN.items():
        codec, _, _, prior = oracle.PLAN[canonical]
        obj, fn = oracle.visitor(objects, codec)
        symbol, body, fields, _, _ = fn
        if not (len(body) == t.fde[a]-a == t.fde[canonical]-canonical):
            raise AssertionError()
        target = t.read(a, len(body))
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        if not (bindings(a, target, rels) == dests):
            raise AssertionError()
        old = t.read(canonical, len(body))
        if not (bindings(canonical, old, rels) == prior):
            raise AssertionError()
        if not (sum(x != y for x, y in zip(prior, dests, strict=True)) == 7):
            raise AssertionError()
        wrong = bytearray(target)
        struct.pack_into('<i', wrong, 0xad, prior[0] - a - 0xb1)
        if not (census.byte_progress.compare(body, wrong, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(a, wrong, rels) != dests):
            raise AssertionError()
        if not (census.byte_progress.compare(body, old, rels)['relocation_qualified']):
            raise AssertionError()
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        score = census.byte_progress.compare(body, target, rels)
        if not (score['relocation_qualified']):
            raise AssertionError()
        print(codec, hex(a), len(body), score['raw_equal_bytes'], score['equal_non_relocation_bytes'])
        print('different bindings', [(hex(r['offset']), hex(x), hex(y))
                                     for r, x, y in zip(rels, prior, dests, strict=True) if x != y])
        names = []
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            if not (add == -4 and body[off:off+4] == bytes(4)):
                raise AssertionError()
            name = sym.name or obj.sections[sym['st_shndx']].name
            if not (seen.setdefault(name, dest) == dest):
                raise AssertionError()
            names.append(name)
            if dest == LOC:
                if not (kind == 2 and t.read(LOC, 24) == t.read(0x642c0d0, 24)):
                    raise AssertionError()
                if not (t.read(t.rel[LOC], 61) == t.read(t.rel[0x642c0d0], 61)):
                    raise AssertionError()
                oracle.data(t, obj, sym, 0x642c0d0)
            elif dest in (OVERFLOW, PANIC):
                if not (kind == 9 and t.rel[dest] == oracle.GOT[dest] in t.fde):
                    raise AssertionError()
                if not (('panic_in_cleanup' if dest == PANIC else 'panic_const_add_overflow') in name):
                    raise AssertionError()
            elif dest == RESUME:
                if not (kind == 4 and name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (kind == 4 and dest in t.fde):
                    raise AssertionError()
                hits = oracle.m.child(t, objects if sym.name else [obj], name, dest)
                print('helper', hex(dest), hits)
                if dest in (0x39afe30, 0x39a50a0):
                    sizes = (5044, 4924) if a == 0x3b74a40 else (3842, 3743)
                    if not (len(hits) == 1 and hits[0][1:] == (*sizes, False)):
                        raise AssertionError()
                else:
                    if not (hits and all(h[-1] for h in hits)):
                        raise AssertionError()
            changed = bytearray(target)
            changed[off] ^= 1
            if not (census.byte_progress.compare(body, changed, rels)['relocation_qualified']):
                raise AssertionError()
            if not (bindings(a, changed, rels) != dests):
                raise AssertionError()
        for b in [t.read(a+1, len(body)), bytes([target[0]^1])+target[1:]]:
            if not (not census.byte_progress.compare(body, b, rels)['relocation_qualified']):
                raise AssertionError()
        _, control = oracle.visitor(controls, codec)
        if not (control[1] == body and census.rows_for(control) == census.rows_for(fn)):
            raise AssertionError()
        _, parent = oracle.visitor(controls, codec.removesuffix(' entry'))
        if not (len(parent[1]) == t.fde[caller]-caller):
            raise AssertionError()
        bad = census.byte_progress.compare(parent[1], t.read(caller, len(parent[1])), census.rows_for(parent))
        if not (not bad['relocation_qualified']):
            raise AssertionError()
        count = len(bad['non_relocation_difference_offsets'])
        if not (count == (63 if a == 0x3b74a40 else 59)):
            raise AssertionError()
        print('six units, entry equal, parent differences', count)
        table = unwind(t, frames[a], obj, fn)
        print('LSDA', table, list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=codec+' next_entry_seed (ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange)',
                         mangled=symbol, offset=len(pool), relocations=rels, names=names,
                         caller=caller, site=pc, exception_table=table, bindings=dests,
                         body_sha256=digest(body), target_body_sha256=digest(target), **score))
        pool += body
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    trace(t)
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r['start'] in PLAN}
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
