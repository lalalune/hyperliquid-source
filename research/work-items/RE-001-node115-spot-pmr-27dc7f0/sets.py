"""RE-001 #3906. Compare the set-valued sequence readers without executing the node."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from levels import ARRAY, JSON, RESUME, SLOTS, bindings, c, edge, fde_extents, imports, lea, sha, unwind

KEY = 'alt_state_decode::User'
ITEM = 'alt_state_decode::Token'
GROW, BUILD, NEXT, DROP, VECTOR = 0x64e6898, 0x2da7f10, 0x2444c50, 0x2476150, 0x27780e0
SLOTS[GROW] = 0x43bc3d0
CASES = {
    0x27dc7f0: (1050, 0x19f5700, 0x19f58e3, 0x1b064a0, ARRAY),
    0x27ed530: (842, 0x2d84360, 0x2d84451, 0x1dd8290, JSON),
}


def anchors(t):
    imports(t)
    edge(t, 0x197a6c0, 0x197b2e4, 0x19f5700)
    edge(t, 0x197a6c0, 0x197dba7, 0x19f5700)
    edge(t, 0x1eeeca0, 0x1eef599, 0x2d84360)
    fields = b'pmrsohstruct SpotClearinghouse with 14 elements'
    if not (t.read(lea(t, 0x197d320), len(fields)) == fields):
        raise AssertionError()
    print('field reference', hex(lea(t, 0x197d320)), fields.decode())
    edge(t, 0x1dd8290, 0x1dd852b, 0x1e2f110)
    edge(t, 0x1e2f110, 0x1e2f386, NEXT)
    edge(t, DROP, 0x24761c6, NEXT)
    if not (t.read(0x2444c8c, 4) == bytes.fromhex('0fb74f62')):
        raise AssertionError()
    if not (t.read(0x2444d3a, 5) == bytes.fromhex('bec8000000')):
        raise AssertionError()
    if not (t.read(0x27dc80c, 6) == b'\x81\xfd' + struct.pack('<I', (1<<20)//48)):
        raise AssertionError()
    if not (t.read(0x27dca28, 5) == bytes.fromhex('488b4c0518')):
        raise AssertionError()
    if not (t.read(0x27dcaa6, 4) == bytes.fromhex('4983c630')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()


def expected(reader, access, links):
    GROW, BUILD, NEXT, DROP, VECTOR = links
    free, panic = 0x64df4a0, 0x64df4c0
    head = [reader, GROW] if access == ARRAY else [GROW, reader]
    head += [NEXT, free, BUILD, 0x5f7454]
    if access == ARRAY:
        head = [0x64df480, *head, 0x18bdb30, 0x64df498]
    else:
        head.append(0x2e322d0)
    return head + [DROP, panic, VECTOR, panic, DROP, RESUME, free, RESUME, panic]


def check_helpers(t, objects, symbols, item, required):
    functions = {}
    for obj in objects:
        for fn in obj.funcs:
            if item.split('::')[-1] in fn[0]:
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
        if a in required:
            if not (ok):
                raise AssertionError()


def compare(args, packet, anchors, cases, item, links, required):
    GROW, BUILD, NEXT, DROP, VECTOR = links
    pair = KEY + ', alloc::collections::btree::set::BTreeSet<' + item + '>'
    SLOTS[GROW] = 0x43bc3d0
    t = c.Target()
    print('node115', c.SHA)
    anchors(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]
    pool, rows, symbols = bytearray(), [], {}
    for a, (size, caller, site, reader, access) in cases.items():
        edge(t, caller, site, a)
        [(obj, fn)] = [(obj, fn) for obj in objects for fn in obj.funcs
                       if 'MapVisitor' in fn[0] and 'visit_seq' in fn[0] and len(fn[1]) == size]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{pair}>') and access in name):
            raise AssertionError()
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        target, body = t.read(a, size), fn[1]
        want = expected(reader, access, links)
        rel = bindings(t, obj, fn, a, target, want)
        for r, dst in zip(rel, want, strict=True):
            if dst in (reader, GROW, BUILD, NEXT, DROP, VECTOR):
                symbol = r['symbol']
                if not ((item if dst in (NEXT, DROP) else pair) in symbol):
                    raise AssertionError()
                if not (symbols.setdefault(dst, symbol) == symbol):
                    raise AssertionError()
        comp = c.byte_progress.compare(body, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        for off in ([0, 0x1e, 0x23c, 0x2b9] if access == ARRAY else [0]):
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
                         symbol=f'SmallMap<{pair}>::visit_seq layout probe ({access})',
                         body_sha256=sha(body), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), hex(site), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(body)
    check_helpers(t, objects, symbols, item, required)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode, capacity, value offset, stride and builder controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (packet / filename).write_bytes(data)
        else:
            if not ((packet / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    compare(parser.parse_args(), HERE, anchors, CASES, ITEM, (GROW, BUILD, NEXT, DROP, VECTOR),
            (NEXT, DROP, VECTOR, 0x1b064a0, SLOTS[GROW]))
