"""RE-001 #3906. Check four Content map entry readers and their key dispatch."""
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
USER = 'alt_state_decode::User'
STRING = 'alt_state_decode::votes::UnvalidatedString'
TEXT = f'map_rows::Wrap<{STRING}>'
PLAN = {
    # caller, call, error, model key, key helper, nested key helper
    0x3b737e0: (0x3752440, 0x375250d, MP, USER, 0x3a9ef50, 0x3aa22d0),
    0x3b73a70: (0x37333b0, 0x373346d, MP, TEXT, 0x3a9d880, 0x3aa0d20),
    0x3b75c20: (0x375e220, 0x375e2f0, JSON, TEXT, 0x3a9c8b0, 0x398c560),
    0x3b75e50: (0x3750910, 0x37509e2, JSON, USER, 0x3a9d990, 0x3a9ce00),
}


def bindings(a, code, rels):
    return [a+r['offset']+4+struct.unpack_from('<i', code, r['offset'])[0] for r in rels]


def name(obj, sym):
    return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')


def compare(t, frames, paths):
    funcs = {}
    groups = [sorted(p.glob('map_rows_bin.map_rows.map_rows.*.rcgu.o')) for p in paths]
    if not (len(groups[0]) == 4):
        raise AssertionError()
    for p, q in zip(*groups, strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print('equal object', digest(p.read_bytes()))
        obj = census.Obj(p)
        for f in obj.funcs:
            funcs.setdefault(f[0], []).append((obj, f))
    entries = [s for s in funcs if 'next_entry_seed' in s]
    labels = dict(zip(census.demangle(entries), entries, strict=True))

    def entry(codec, key):
        label = (f'<serde::private::de::content::MapDeserializer<{codec}> as '
                 'serde_core::de::MapAccess>::next_entry_seed::<'
                 f'core::marker::PhantomData<{key}>, '
                 'core::marker::PhantomData<alt_state_decode::Unvalidated<u64>>>')
        pair, = funcs[labels[label]]
        return pair

    def check(addr, pair):
        obj, fn = pair
        if not (t.fde[addr]-addr == len(fn[1])):
            raise AssertionError()
        code = t.read(addr, len(fn[1]))
        score = census.byte_progress.compare(fn[1], code, census.rows_for(fn))
        if not (score['relocation_qualified']):
            raise AssertionError()
        if not (not census.operand_check(t, obj, fn, addr)[1]):
            raise AssertionError()
        print(hex(addr), len(code), score['raw_equal_bytes'], score['equal_non_relocation_bytes'],
              digest(fn[1]))
        return score

    def first_call(pair):
        o, f = pair
        _, k, sym, add = f[2][0]
        if not ((k, add) == (4, -4)):
            raise AssertionError()
        child, = funcs[name(o, sym)]
        return child

    rows, pool, seen = [], b'', {}
    for a, (caller, pc, codec, key, k, inner) in PLAN.items():
        if not (caller <= pc <= t.fde[caller]-5):
            raise AssertionError()
        if not (t.read(pc, 5) == b'\xe8' + struct.pack('<i', a-pc-5)):
            raise AssertionError()
        suffix = 'bb00800000480f42da' if a == 0x3b75c20 else '41bc008000004c0f42e2'
        clamp = bytes.fromhex('4881fa00800000' + suffix)
        if not (t.read(caller, pc-caller).count(clamp) == 1):
            raise AssertionError()
        print(hex(caller), clamp.hex(), hex(pc), t.read(pc, 5).hex(), codec, key)
        v = 0x396fb20 if codec == MP else 0x396ef80
        prefix = [k, v, DROP, v, FREE] if codec == MP else [k, DROP, v, FREE, v]
        extra = [FREE] if key == TEXT else []
        dests = (prefix + extra + [LOC, OVERFLOW, FREE] + extra
                 + [RESUME, DROP, PANIC, DROP, DROP, RESUME, PANIC])
        obj, fn = entry(codec, key)
        symbol, body, fields, _, _ = fn
        score = check(a, (obj, fn))
        target = t.read(a, len(body))
        if not (bytes.fromhex('488d484048894e280fb60880f916') in target[:48]):
            raise AssertionError()
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        if not (bindings(a, target, rels) == dests):
            raise AssertionError()
        names, visited = [], set()
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            if not (add == -4 and body[off:off+4] == bytes(4)):
                raise AssertionError()
            n = name(obj, sym)
            names.append(n)
            if not (seen.setdefault(n, dest) == dest):
                raise AssertionError()
            if dest == LOC:
                if not (kind == 2 and t.read(LOC, 24) == t.read(0x642c0d0, 24)):
                    raise AssertionError()
                if not (t.read(t.rel[LOC], 61) == t.read(t.rel[0x642c0d0], 61)):
                    raise AssertionError()
                oracle.data(t, obj, sym, 0x642c0d0)
            elif dest in GOT:
                va, label = GOT[dest]
                if not (kind == 9 and t.rel[dest] == va in t.fde and label in n):
                    raise AssertionError()
            elif dest == RESUME:
                if not (kind == 4 and n == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (kind == 4 and dest in (k, v, DROP)):
                    raise AssertionError()
                child, = funcs[n]
                if dest not in visited:
                    check(dest, child)
                    visited.add(dest)
                if dest == k:
                    check(inner, first_call(child))
                    o, f = child
                    ds = bindings(k, t.read(k, len(f[1])), census.rows_for(f))
                    print('nested', list(map(hex, ds)))
                    if not (set(ds) == {FREE, RESUME, inner}):
                        raise AssertionError()
                    for (_, typ, ref, delta), d in zip(f[2], ds, strict=True):
                        expect = {FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume',
                                  inner: first_call(child)[1][0]}
                        if not (delta == -4 and typ == (9 if d == FREE else 4)):
                            raise AssertionError()
                        if not (name(o, ref) == expect[d]):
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
        if key == USER or codec == MP:
            other = entry(codec, 'alt_state_decode::Address' if key == USER else STRING)
            check(a, other)
            alt, ref = first_call(other), k
            if key == TEXT:
                check(k, alt)
                alt, ref = first_call(alt), inner
            lengths = len(alt[1][1]), t.fde[ref]-ref
            print('alternative key mismatch', hex(ref), lengths)
            if not (lengths == {0x3b737e0: (627, 235), 0x3b75e50: (323, 237),
                               0x3b73a70: (296, 271)}[a]):
                raise AssertionError()
        if a == 0x3b73a70:
            # The two consecutive newtype helpers have identical code before linking.
            good = first_call(first_call((obj, fn)))
            extra_wrap = entry(codec, f'map_rows::Wrap<{TEXT}>')
            for addr in (a, k, inner):
                check(addr, extra_wrap)
                extra_wrap = first_call(extra_wrap)
            off = good[1][2][0][0]
            last = inner + off + 4 + struct.unpack('<i', t.read(inner+off, 4))[0]
            if not (last == 0x398c430):
                raise AssertionError()
            check(last, first_call(good))
            if not (len(extra_wrap[1][1]) == 271 and t.fde[last]-last == 296):
                raise AssertionError()
            print('extra wrapper mismatch', hex(last), 271, 296)
        table = unwind(t, frames[a], obj, fn)
        print('LSDA', table, list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=f'{codec} Content next_entry_seed model ({key}, Unvalidated<u64>)',
                         mangled=symbol, offset=len(pool), relocations=rels, names=names,
                         caller=caller, site=pc, exception_table=table, bindings=dests,
                         body_sha256=digest(body), target_body_sha256=digest(target), **score))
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
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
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
