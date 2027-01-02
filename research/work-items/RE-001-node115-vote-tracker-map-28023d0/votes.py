"""RE-001 #3906. Compare the three at2 sequence readers without executing the node."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from levels import ARRAY, BYTE, JSON, COPY, RESUME, SLOTS, bindings, c, edge, fde_extents, imports, lea, sha, unwind

KEY = 'alt_state_decode::votes::ValidatorL1VoteAction'
VALUE = 'alt_state_decode::votes::ActionTracker'
PAIR = KEY + ', ' + VALUE
GROW = 0x64e6888
SLOTS[GROW] = 0x43bd0f0
BUILD = 0x2dacaf0
CASES = {
    0x27d8c40: (928, 0x2d60af0, 0x2d60be1, 0x1de2bc0, JSON),
    0x28023d0: (1181, 0x19e68f0, 0x19e6ad3, 0x196bf00, ARRAY),
    0x2803b80: (1202, 0x19e68f0, 0x19e6de8, 0x264f9b0, BYTE),
}


def anchors(t):
    imports(t)
    fields = b'prune_bucket_guardat2activehcstruct ValidatorL1VoteTracker with 4 elements'
    for start, call, dst, label in ((0x1b8fc60, 0x1b90268, 0x19e68f0, 0x1b90916),
                                    (0x1ee5cf0, 0x1ee61ed, 0x2d60af0, 0x1ee65e1)):
        edge(t, start, call, dst)
        if not (start <= label < t.fde[start] and t.read(lea(t, label), len(fields)) == fields):
            raise AssertionError()
        print('tracker', hex(start), hex(call), hex(dst), hex(label), fields.decode())
    edge(t, 0x19e68f0, 0x19e6a25, 0x27c65a0)
    if not (t.read(lea(t, 0x27c668c), 21) == b'ValidatorL1VoteAction'):
        raise AssertionError()
    edge(t, 0x27c65a0, 0x27c690a, BUILD)
    edge(t, BUILD, 0x2dacb4a, 0x2e46e50)
    if not (t.read(0x28023ea, 7) == bytes.fromhex('4181fc') + struct.pack('<I', (1<<20)//304)):
        raise AssertionError()
    if not (t.read(0x2802764, 14) == bytes.fromhex('498dbeb00000004d8da630010000')):
        raise AssertionError()
    if not (t.read(0x2dacb39, 7) == bytes.fromhex('4c8dae30010000')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    if not (t.read(0x642e2b8+8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()


def expected(reader, access):
    alloc, err, free, panic = 0x64df480, 0x64df498, 0x64df4a0, 0x64df4c0
    cleanup = [0x23114c0, 0x230e990, free]
    if access == JSON:
        out = [COPY, reader, GROW, *cleanup, BUILD, 0x5f7454, 0x2e322d0]
    else:
        out = [alloc, err, COPY, reader, COPY] if access == BYTE else [alloc, COPY, reader]
        out += [GROW, BUILD, *cleanup, 0x5f7454, 0x18bdb30]
        out += [0x642e2b8, 0x64df520] if access == BYTE else [err]
    return out + [0x2777740, panic, 0x230e990, panic, 0x22fea60, free, RESUME,
                  panic, 0x2779870, RESUME, panic]


def check_helpers(t, objects, symbols):
    functions = {}
    for obj in objects:
        for fn in obj.funcs:
            if 'ValidatorL1VoteAction' in fn[0] or 'ActionTracker' in fn[0]:
                functions.setdefault(fn[0], []).append((obj, fn))
    names = dict(zip(functions, c.demangle(list(functions)), strict=True))
    for dst, symbol in sorted(symbols.items()):
        a = SLOTS.get(dst, dst)
        size = t.fde[a] - a
        target = t.read(a, size)
        options = set()
        for name, candidates in functions.items():
            if names[name] != symbol:
                continue
            for obj, fn in candidates:
                body = fn[1]
                if len(body) != size:
                    options.add((False, -1, len(body), sha(body)))
                    continue
                res = c.byte_progress.compare(body, target, c.rows_for(fn))
                ok = res['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]
                options.add((ok, res['raw_equal_bytes'], size, sha(body)))
        ok, raw, n, digest = max(options, default=(False, -1, 0, 'unresolved'))
        print('helper' if ok else 'open', hex(a), size, 'source', n, digest,
              'raw', raw if raw >= 0 else 'unmeasured')
        if a in (0x196bf00, 0x264f9b0, 0x1de2bc0, 0x2779870):
            if not (ok):
                raise AssertionError()


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    anchors(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]
    pool, rows, symbols = bytearray(), [], {}
    for a, (size, caller, site, reader, access) in CASES.items():
        edge(t, caller, site, a)
        [(obj, fn)] = [(obj, fn) for obj in objects for fn in obj.funcs
                       if 'MapVisitor' in fn[0] and 'visit_seq' in fn[0] and len(fn[1]) == size]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{PAIR}>') and access in name):
            raise AssertionError()
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        target, body = t.read(a, size), fn[1]
        want = expected(reader, access)
        rel = bindings(t, obj, fn, a, target, want)
        for r, dst in zip(rel, want, strict=True):
            if dst in (reader, GROW, BUILD, 0x2777740, 0x22fea60, 0x2779870, 0x23114c0, 0x230e990):
                symbol = r['symbol']
                if not ({0x23114c0: KEY, 0x230e990: VALUE}.get(dst, PAIR) in symbol):
                    raise AssertionError()
                if not (symbols.setdefault(dst, symbol) == symbol):
                    raise AssertionError()
        comp = c.byte_progress.compare(body, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        for off in ([0, 0x28023ed-a, 0x2802767-a, 0x280276e-a] if access == ARRAY else [0]):
            changed = bytearray(target)
            changed[off] ^= 1
            if not (not c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
        changed = bytearray(target)
        changed[rel[want.index(BUILD)]['offset']] ^= 1
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, changed, want)
        except AssertionError:
            pass
        else:
            raise AssertionError('redirected builder accepted')
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{PAIR}>::visit_seq layout probe ({access})',
                         body_sha256=sha(body), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), hex(site), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(body)
    check_helpers(t, objects, symbols)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode, capacity, value offset, stride and builder controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / filename).write_bytes(data)
        else:
            if not ((HERE / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
