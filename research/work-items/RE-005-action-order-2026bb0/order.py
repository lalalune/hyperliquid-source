"""RE-005 #3912. OrderAction buffered readers in node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-modify-aqav2-214fe50'))
from aqav2 import (compare, definition, demangle, digest, encode, exports, inspect_body,
                   local, referents, register, require, rust, unwind, uw)

J, R = 0x2026bb0, 0x20c8420
PATTERN = 'deps_content_bin-*.deps_content-*.rcgu.o.rcgu.o'
KEYS = [x.hex() for x in (b'orders', b'grouping', b'builder')]
LABEL = b'struct OrderAction with 3 elements'


def find(root):
    paths = sorted((root/'t'/rust.TRIPLE/'release/deps').glob(PATTERN))
    require(len(paths) == 16, 'wires units')
    objects = [uw.Object(p.read_bytes()) for p in paths]
    found = {}
    for u, ob in enumerate(objects):
        for names, i, v, n in ob.functions():
            for name in names:
                if not all(s in name for s in ('OrderAction', 'ContentDeserializer', 'deserialize_struct')):
                    continue
                symbol = demangle(name).split('.llvm.')[0]
                if '::OrderAction as ' not in symbol:
                    continue
                h, = [a for word, a in [('serde_json', J), ('rmp_serde', R)] if word in symbol]
                require(h not in found and v == 0 and len(ob.section(i)) == n, 'reader symbol')
                found[h] = u, i, symbol, ob.section(i)
    require(set(found) == {J, R}, 'both readers')
    return objects, found


def build(root, im, node):
    objects, found = find(root)
    index = exports(objects)
    selected = {(u, i):h for h, (u, i, _, _) in found.items()}
    rows = {h:dict(code=code.hex()) for h, (_, _, _, code) in found.items()}
    refs = referents.extract(root, 't', helpers=selected, helpers_by_va=rows, pattern=PATTERN)
    bodies, accepted, resolved = {}, {}, {}
    for h, (u, i, name, code) in found.items():
        ob = objects[u]
        bodies[h] = inspect_body(ob, i, 0, len(code), h, im, node)
        fields = []
        for t, (k, s, a) in sorted(ob.relocations(i).items()):
            if k == 2:
                ref = refs[h][t]
                if ref['kind'] == 'location':
                    ref['raw'] = '00'*16 + ref['raw'][32:]
                what = {'bytes':('bytes', ref.get('raw')), 'slices':('strings', ref.get('strings')),
                        'table':('table', ref.get('offsets')), 'location':('data', None), 'vtable':('data', None),
                        'function':('symbol', ref.get('name'))}[ref['kind']]
            else:
                require(k in (4, 9) and a == -4, 'call relocation')
                sym = ob.symbol(s) or ob.section_name(ob.syms[s][2]).removeprefix('.text.')
                what = 'symbol', demangle(sym).split('.llvm.')[0]
                dest = im.operand(h, t)
                if k == 4 and local(dest):
                    key = definition(ob, s, index)
                    require(resolved.setdefault(dest, key) == key, 'shared helper')
                    if dest not in bodies:
                        bodies[dest] = inspect_body(*key, dest, im, node)
            fields.append((dict(offset=t, width=4, kind=k, addend=a), what))
        accepted[h] = (name, code, fields), 'literals'
    require(len(set(resolved.values())) == len(resolved), 'split definition')
    records, data = rust.records(im, accepted, b'')
    return dict(rust.pack(records), bodies=bodies, pc32=refs), data


def priority(im):
    # Tag comparison, setne, unsigned bound, setb and OR. Branch polarity differs.
    for h, at in [(J, 1145), (R, 1274), (0x241c0b0, 85), (0x241c160, 58)]:
        before = '83fe030f95c081fa' if h == J else '83f8030f95c281f9'
        after = '0f92c108c1' if h == J else '400f92c64008d6'
        branch = '0f85' if h == J else '0f84' if h == R else '74'
        bound = int.from_bytes(im.at(h+at+8, 4), 'little')
        actual = im.at(h+at, 12+len(after+branch)//2)
        require(bound == 100000001 and actual.hex() == before+'01e1f505'+after+branch, 'priority predicate')
        errors = [(tag, rate) for tag in range(4) for rate in (0, bound-1, bound, 2**32-1)
                  if not (tag != 3 or rate < bound)]
        require(errors == [(3, 100000001), (3, 4294967295)], 'predicate boundary')
        print('predicate', hex(h), at, actual.hex(), 'inferred rejected samples', errors)


def replay(doc, data, im, node):
    rows = rust.unpack(doc)
    require(doc['target_sha256'] == rust.SHA and not rust.reused(rows) and
            [(r['start'], r['end']) for r in rows] == [(J, 0x2027bd8), (R, 0x20c9906)], 'selection')
    stats = rust.measure(im, rows, data)
    require(stats['raw_equal'] == 8808 and stats['bytes'] == 9486, 'totals')
    print(stats)
    source = {}
    reached = {J, R}
    for r in rows:
        h = r['start']
        require(rust.types(r) == ['OrderAction'], 'type')
        start = r['source_offset']
        body = data[start:start+r['end']-h]
        fields = r['relocations']
        source[h] = dict(code=body.hex(), fields=fields)
        counts = Counter(f['kind'] for f in fields)
        require(counts == ({2:36, 4:35, 9:18} if h == J else {2:40, 4:37, 9:18}), 'mask')
        masked = {f['offset']+i for f in fields for i in range(4)}
        require(len(masked) == 4*len(fields), 'overlap')
        for t in (0, max(set(range(len(body)))-masked)):
            require(not compare(unwind.flip(body, t), im.body(h), fields)['relocation_qualified'], 'fixed flip')
        expected = [(0x2b817d0, 2903), (0x2880330, 590)] if h == J else [(0x2b84370, 2918), (0x287fd30, 693)]
        for caller, t in expected:
            require(im.at(caller+t-1, 1) == b'\xe8' and im.operand(caller, t) == h, 'caller')
        pc = doc['pc32'][str(h)]
        for t in ((792, 859) if h == J else (939, 1009)):
            require(pc[str(t)]['strings'] == KEYS and not rust.refers(im, h, t, ('strings', KEYS[::-1])), 'keys')
        t = 1704 if h == J else 2041
        require(pc[str(t)]['strings'] == [LABEL.hex()] and im.operand(h, t) == 0x642b148 and
                not rust.refers(im, h, t, ('strings', [LABEL.replace(b'3', b'2').hex()])), 'descriptor')
        require(len(pc[str(378 if h == J else 372)]['offsets']) == 15, 'dispatch')
        calls = Counter()
        for f, ref in zip(fields, r['refers'], strict=True):
            t, k = f['offset'], f['kind']
            dest = a = im.operand(h, t)
            if k == 2:
                q = pc[str(t)]
                if q['kind'] == 'vtable':
                    print('vtable', hex(h), t, hex(a), hex(im.pointers[a+24]), q['method'])
                continue
            if k == 9:
                dest = im.pointers[a]
            elif local(dest):
                calls[dest] += 1
                reached.add(dest)
            print('call', hex(h), t, k, hex(a), hex(dest), ref[1])
        require((len(calls), sum(calls.values())) == ((9, 18) if h == J else (13, 29)), 'direct sites')
        print(hex(h), counts, 'direct in lane', sum(calls.values()), 'distinct', len(calls))
    referents.verify(doc['pc32'], im, node, helper_rows=source)
    require(reached == set(map(int, doc['bodies'])), 'direct coverage')
    priority(im)
    for a, row in doc['bodies'].items():
        h = int(a)
        require(digest(im.body(h)) == row['target_sha256'] and row['target_size'] == len(im.body(h)), 'body')
        if h == 0x18bdbb0:
            require((row['size'], row['target_size']) == (220, 218), 'custom extent')
            print('extent miss', hex(h), 220, 218)
            continue
        f = node.fdes[h]
        lsda = node.frame(h)['lsda'] or b''
        actual = node._record_bytes(f['fde'])
        placed = bytes.fromhex(row['placed_fde'])
        if h == 0x21defe0:
            require(row['padding'] == 4 and placed[4:] == actual[4:]+bytes(4)
                    and int.from_bytes(placed[:4], 'little') == len(actual), 'frame padding')
        else:
            require(placed == actual, 'frame')
        require(row['size'] == len(im.body(h)) and row['cie'] == node._record_bytes(f['cie']).hex()
                and (row['lsda'] or '') == lsda.hex(), 'unwind')
        print('body', hex(h), row['size'], row['raw'], row['fixed'], 'FDE/LSDA', len(actual), len(lsda),
              'extra padding', row.get('padding', 0))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--objects', type=Path)
    p.add_argument('--optional', type=Path)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data, uw.TARGET_NAMES)
    print('node #115', rust.SHA)
    report, bodies = HERE/'comparison.json', HERE/'bodies.bin'
    if args.optional:
        _, control = find(args.optional)
        for h, size in [(J, 4177), (R, 5306)]:
            code = control[h][3]
            require(len(code) == size != len(im.body(h)), 'optional vector control')
            print('optional vector', hex(h), size, len(im.body(h)), digest(code))
    if args.objects:
        doc, raw = build(args.objects, im, node)
        payload = encode(doc)
        if args.write:
            replay(json.loads(payload), raw, im, node)
            report.write_bytes(payload)
            bodies.write_bytes(raw)
        require(payload == report.read_bytes() and raw == bodies.read_bytes(), 'object drift')
    else:
        require(not args.write, 'objects required')
    saved = json.loads(report.read_bytes())
    replay(saved, bodies.read_bytes(), im, node)
    if args.register:
        register(im, saved, HERE, 'node115-re005-order-content-')
