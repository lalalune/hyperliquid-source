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
        assert b[:2] == b'\x48\x8d' and b[2] & 0xc7 == 5
        assert site + 7 + struct.unpack_from('<i', b, 3)[0] == dest
        print(hex(site), b.hex(), hex(dest))

    for site in (0x39aff5c, 0x39a51ba):
        lea(site, 0x6473298)
    text = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    assert t.rel[0x6473298] == 0x7af8ce and t.read(0x7af8ce, len(text)) == text
    for site in (0x39b00b0, 0x39a5315):
        lea(site, 0x6492c28)
    for i, name in enumerate(b'mnrkc'):
        slot = 0x6492c28 + 16*i
        assert t.read(slot+8, 8) == struct.pack('<Q', 1)
        assert t.read(t.rel[slot], 1) == bytes([name])
        print(hex(slot), hex(t.rel[slot]), chr(name))
    for a, (caller, pc, _, _) in PLAN.items():
        assert caller <= pc <= t.fde[caller]-5
        assert t.read(pc, 5) == b'\xe8' + struct.pack('<i', a-pc-5)
        bound = struct.pack('<I', (1 << 20)//56)
        clamp = b'\x48\x81\xfa' + bound + b'\xbb' + bound + b'\x48\x0f\x42\xda'
        assert t.read(caller, pc-caller).count(clamp) == 1
        print(hex(caller), clamp.hex(), hex(pc), t.read(pc, 5).hex(), hex(a))


def bindings(a, code, rels):
    return [a+r['offset']+4+struct.unpack_from('<i', code, r['offset'])[0] for r in rels]


def load(path, count):
    files = sorted(path.glob('map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o'))
    assert len(files) == count
    return files


def compare(t, frames, paths):
    objects = []
    groups = [load(p, 8) for p in paths[:2]]
    for group, root in zip(groups, paths[:2]):
        unit, = root.glob('map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.12.rcgu.o.rcgu.o')
        group.append(unit)
    for p, q in zip(*groups, strict=True):
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print('equal object', digest(p.read_bytes()))
        objects.append(census.Obj(p))
    controls = [census.Obj(p) for p in load(paths[2], 6)]
    seen, rows, pool = {}, [], b''
    for a, (caller, pc, canonical, dests) in PLAN.items():
        codec, _, _, prior = oracle.PLAN[canonical]
        obj, fn = oracle.visitor(objects, codec)
        symbol, body, fields, _, _ = fn
        assert len(body) == t.fde[a]-a == t.fde[canonical]-canonical
        target = t.read(a, len(body))
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        assert bindings(a, target, rels) == dests
        old = t.read(canonical, len(body))
        assert bindings(canonical, old, rels) == prior
        assert sum(x != y for x, y in zip(prior, dests, strict=True)) == 7
        wrong = bytearray(target)
        struct.pack_into('<i', wrong, 0xad, prior[0] - a - 0xb1)
        assert census.byte_progress.compare(body, wrong, rels)['relocation_qualified']
        assert bindings(a, wrong, rels) != dests
        assert census.byte_progress.compare(body, old, rels)['relocation_qualified']
        assert not census.operand_check(t, obj, fn, a)[1]
        score = census.byte_progress.compare(body, target, rels)
        assert score['relocation_qualified']
        print(codec, hex(a), len(body), score['raw_equal_bytes'], score['equal_non_relocation_bytes'])
        print('different bindings', [(hex(r['offset']), hex(x), hex(y))
                                     for r, x, y in zip(rels, prior, dests, strict=True) if x != y])
        names = []
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            assert add == -4 and body[off:off+4] == bytes(4)
            name = sym.name or obj.sections[sym['st_shndx']].name
            assert seen.setdefault(name, dest) == dest
            names.append(name)
            if dest == LOC:
                assert kind == 2 and t.read(LOC, 24) == t.read(0x642c0d0, 24)
                assert t.read(t.rel[LOC], 61) == t.read(t.rel[0x642c0d0], 61)
                oracle.data(t, obj, sym, 0x642c0d0)
            elif dest in (OVERFLOW, PANIC):
                assert kind == 9 and t.rel[dest] == oracle.GOT[dest] in t.fde
                assert ('panic_in_cleanup' if dest == PANIC else 'panic_const_add_overflow') in name
            elif dest == RESUME:
                assert kind == 4 and name == '_Unwind_Resume'
            else:
                assert kind == 4 and dest in t.fde
                hits = oracle.m.child(t, objects if sym.name else [obj], name, dest)
                print('helper', hex(dest), hits)
                if dest in (0x39afe30, 0x39a50a0):
                    sizes = (5044, 4924) if a == 0x3b74a40 else (3842, 3743)
                    assert len(hits) == 1 and hits[0][1:] == (*sizes, False)
                else:
                    assert hits and all(h[-1] for h in hits)
            changed = bytearray(target)
            changed[off] ^= 1
            assert census.byte_progress.compare(body, changed, rels)['relocation_qualified']
            assert bindings(a, changed, rels) != dests
        for b in [t.read(a+1, len(body)), bytes([target[0]^1])+target[1:]]:
            assert not census.byte_progress.compare(body, b, rels)['relocation_qualified']
        _, control = oracle.visitor(controls, codec)
        assert control[1] == body and census.rows_for(control) == census.rows_for(fn)
        _, parent = oracle.visitor(controls, codec.removesuffix(' entry'))
        assert len(parent[1]) == t.fde[caller]-caller
        bad = census.byte_progress.compare(parent[1], t.read(caller, len(parent[1])), census.rows_for(parent))
        assert not bad['relocation_qualified']
        count = len(bad['non_relocation_difference_offsets'])
        assert count == (63 if a == 0x3b74a40 else 59)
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
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 3
    t = census.Target()
    print('node115', digest(t.raw))
    assert rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'
    trace(t)
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r['start'] in PLAN}
    pool, rows = compare(t, frames, args.dirs)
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
