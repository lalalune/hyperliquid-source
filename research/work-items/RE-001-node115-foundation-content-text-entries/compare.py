"""RE-001 #3906. Check three text-key Content entry readers and two visitors."""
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

DROP, LOC, OVERFLOW, PANIC, RESUME, FREE = (
    0x3b62630, 0x6473b50, 0x64df520, 0x64df4c0, 0x63f0a50, 0x64df4a0)
GOT = {OVERFLOW: (0x1681da0, 'panic_const_add_overflow'),
       PANIC: (0x1680cab, 'panic_in_cleanup'), FREE: (0x635de30, '_rjem_sdallocx')}
MP = 'rmp_serde::decode::Error'
JSON = 'serde_json::error::Error'
KEY = 'map_rows::Wrap<map_rows::Wrap<alt_state_decode::votes::UnvalidatedString>>'
TEXT = 'map_rows::Wrap<map_rows::Wrap<alloc::string::String>>'
ENUM = 'alt_state_decode::votes::ReferenceOracleScalar'
READERS = {
    # caller, site, codec, model value, key, value, control entry size
    0x3b721a0: (0x37430c0, 0x37431a5, MP, TEXT, 0x3b52830, 0x3a9bfb0, 469),
    0x3b72e80: (0x373ae60, 0x373af30, JSON, ENUM, 0x3b52b70, 0x3975910, 435),
    0x3b74320: (0x3753ea0, 0x3753f95, JSON, TEXT, 0x3b52b70, 0x3a9f2e0, 444),
}
STRINGS = {0x3b52830: 0x398c430, 0x3b52b70: 0x398c560}
GAPS = {0x398c430: (295, 296), 0x398c560: (464, 401), 0x3975910: (1905, 805),
        0x3a9bfb0: (671, 666), 0x3a9f2e0: (409, 400)}
PLAN = set(READERS) | set(STRINGS)


def objects(path, count):
    paths = sorted(path.glob('map_rows_bin.map_rows.map_rows.*.rcgu.o'))
    assert len(paths) == count
    return paths


def index(paths):
    funcs = {}
    for p in paths:
        o = census.Obj(p)
        for f in o.funcs:
            funcs.setdefault(f[0], []).append((o, f))
    return funcs


def entry(funcs, codec, value):
    label = (f'<serde::private::de::content::MapDeserializer<{codec}> as '
             'serde_core::de::MapAccess>::next_entry_seed::<'
             f'core::marker::PhantomData<{KEY}>, core::marker::PhantomData<{value}>>')
    candidates = [s for s in funcs if 'next_entry_seed' in s]
    sym, = [s for s, n in zip(candidates, census.demangle(candidates), strict=True) if n == label]
    pair, = funcs[sym]
    return pair


def resolve(a, code, rels):
    return [a+r['offset']+4+struct.unpack_from('<i', code, r['offset'])[0] for r in rels]


def compare(t, frames, paths):
    files = objects(paths[0], 4)
    for p, q in zip(files, objects(paths[1], 4), strict=True):
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print('equal object', digest(p.read_bytes()))
    funcs = index(files)
    control = index(objects(paths[2], 2))
    pairs, destinations, seen = {}, {}, {}
    for a, (caller, site, codec, value, k, v, size) in READERS.items():
        assert caller <= site <= t.fde[caller]-5
        assert t.read(site, 5) == b'\xe8' + struct.pack('<i', a-site-5)
        bound = struct.pack('<I', (1 << 20)//(32 if value == ENUM else 48))
        clamp = b'\x48\x81\xfa' + bound + b'\xbb' + bound + b'\x48\x0f\x42\xda'
        assert t.read(caller, site-caller).count(clamp) == 1
        obj, fn = pairs[a] = entry(funcs, codec, value)
        other = entry(control, codec, value)
        assert len(other[1][1]) == size != len(fn[1])
        print(hex(caller), clamp.hex(), hex(site), t.read(site, 5).hex(), hex(a), 'control', size)
        off, kind, sym, add = fn[2][0]
        assert (kind, add) == (4, -4)
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        visitor, = funcs[name]
        label, = census.demangle([name])
        assert 'visit_newtype_struct' in label and codec in label and 'UnvalidatedString' in label
        assert pairs.setdefault(k, visitor) == visitor
        destinations[a] = ([k, FREE, k] + ([v, DROP] if codec == MP else [DROP, v])
                           + [FREE, LOC, OVERFLOW, FREE, RESUME, FREE, DROP, PANIC,
                              DROP, DROP, RESUME, PANIC])
        s = STRINGS[k]
        destinations[k] = ([s, s, s] if codec == MP else [s, FREE, s, s]) + [FREE]*4 + [RESUME]

    pool, rows = b'', []
    for a in sorted(PLAN):
        obj, fn = pairs[a]
        symbol, body, fields, _, _ = fn
        assert len(body) == t.fde[a]-a
        target = t.read(a, len(body))
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        score = census.byte_progress.compare(body, target, rels)
        assert score['relocation_qualified'] and not census.operand_check(t, obj, fn, a)[1]
        dests = destinations[a]
        assert resolve(a, target, rels) == dests
        print(hex(a), len(body), score['raw_equal_bytes'], score['equal_non_relocation_bytes'])
        names, visited = [], set()
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            assert add == -4 and body[off:off+4] == bytes(4)
            n = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(n)
            assert seen.setdefault(n, dest) == dest
            wrong = bytearray(target)
            wrong[off] ^= 1
            assert census.byte_progress.compare(body, wrong, rels)['relocation_qualified']
            assert resolve(a, wrong, rels) != dests
            if dest == LOC:
                assert kind == 2 and t.read(LOC, 24) == t.read(0x642c0d0, 24)
                assert t.read(t.rel[LOC], 61) == t.read(t.rel[0x642c0d0], 61)
                oracle.data(t, obj, sym, 0x642c0d0)
            elif dest in GOT:
                va, label = GOT[dest]
                assert kind == 9 and t.rel[dest] == va in t.fde and label in n
            elif dest == RESUME:
                assert kind == 4 and n == '_Unwind_Resume'
            else:
                assert kind == 4 and dest in t.fde
                child, = funcs[n]
                if dest in STRINGS:
                    assert child == pairs[dest]
                elif dest == DROP:
                    b = child[1][1]
                    assert len(b) == t.fde[dest]-dest == 445
                    assert census.byte_progress.compare(
                        b, t.read(dest, len(b)), census.rows_for(child[1]))['relocation_qualified']
                elif dest not in visited:
                    lengths = len(child[1][1]), t.fde[dest]-dest
                    assert lengths == GAPS[dest]
                    print('four-unit gap', hex(dest), lengths, census.demangle([n])[0])
                visited.add(dest)
        for b in [t.read(a+1, len(body)), bytes([target[0]^1])+target[1:]]:
            assert not census.byte_progress.compare(body, b, rels)['relocation_qualified']
        table = unwind(t, frames[a], obj, fn)
        print('LSDA', table, list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol='model '+census.demangle([symbol])[0], mangled=symbol,
                         offset=len(pool), relocations=rels, names=names, exception_table=table,
                         bindings=dests, body_sha256=digest(body), target_body_sha256=digest(target),
                         **score))
        pool += body
    for a in (0x398c430, 0x398c560, 0x3975910):
        size = t.fde[a]-a
        o, f = next((o, f) for items in control.values() for o, f in items
                    if len(f[1]) == size and census.byte_progress.compare(
                        f[1], t.read(a, size), census.rows_for(f))['relocation_qualified'])
        label, = census.demangle([f[0]])
        assert ('ReferenceOracleScalar' if a == 0x3975910 else 'StringVisitor') in label
        assert (MP if a == 0x398c430 else JSON) in label
        assert not census.operand_check(t, o, f, a)[1]
        print('two-unit helper', hex(a), size, digest(f[1]), label)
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
