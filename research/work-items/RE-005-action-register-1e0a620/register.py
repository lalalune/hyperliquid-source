"""RE-005 #3912 direct CValidatorAction::Register, Linux x86-64 node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-modify-aqav2-214fe50'))
from aqav2 import (compare, definition, demangle, digest, encode, exports, inspect_body,
                   local, referents, register, require, rust, unwind, uw)

H, R = 0x1e0a620, 0x1bac420
LABEL = b'struct variant CValidatorAction::Register with 3 elements'
KEYS = [b'profile', b'unjailed', b'initial_wei']


def capture(root, im, node, mode, h):
    paths = sorted((root/mode/rust.TRIPLE/'release/deps').glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o'))
    require(len(paths) == 24, 'CGU count')
    objects = [uw.Object(p.read_bytes()) for p in paths]
    found = {}
    method = 'struct_variant' if mode == 'json' else 'any_inner'
    for u, ob in enumerate(objects):
        for names, i, v, n in ob.functions():
            for name in names:
                if 'CValidatorAction' not in name or method not in name:
                    continue
                symbol = demangle(name).split('.llvm.')[0]
                for s, code, fields in rust.read_object(paths[u])[0]:
                    if s != name or not any(k == 'strings' and LABEL.hex() in a for _, (k, a) in fields):
                        continue
                    reader = 'ReadRefReader'
                    if mode == 'json':
                        reader, = [r for r in ('StrRead', 'SliceRead') if 'read::'+r in symbol]
                    else:
                        require(reader in symbol, 'RMP reader')
                    require(reader not in found and v == 0 and ob.section(i) == code, 'unique section')
                    found[reader] = u, i, symbol, code, fields
    u, i, name, code, fields = found['StrRead' if mode == 'json' else 'ReadRefReader']
    require(len(code) == len(im.body(h)), 'reader extent')
    report = {}
    if mode == 'json':
        _, _, _, other, masks = found['SliceRead']
        require(len(other) == len(code) and [(f['offset'], f['kind']) for f, _ in masks] ==
                [(f['offset'], f['kind']) for f, _ in fields], 'control mask')
        report.update(slice_sha256=digest(other),
                      slice_deltas=[[t, b] for t, b in enumerate(other) if b != code[t]])
    ob = objects[u]
    refs = referents.extract(root, mode, helpers={(u, i): h}, helpers_by_va={h:dict(code=code.hex())},
                             units=24, location=b'src/')[h]
    index = exports(objects)
    bodies = {h:inspect_body(ob, i, 0, len(code), h, im, node)}
    resolved = {}
    normalized = []
    for f, (typ, value) in fields:
        t, k = f['offset'], f['kind']
        dest = im.operand(h, t)
        if k == 2:
            ref = refs[t]
            kind = ref['kind']
            if kind == 'location':
                # The absolute build prefix and its length vary between builds.
                ref['raw'] = '00'*16 + ref['raw'][32:]
            typ, value = {'bytes':('bytes', ref.get('raw')), 'slices':('strings', ref.get('strings')),
                          'table':('table', ref.get('offsets')), 'location':('data', None), 'vtable':('data', None),
                          'function':('symbol', ref.get('name'))}[kind]
        else:
            require(k in (4, 9) and f['addend'] == -4 and typ == 'symbol', 'call relocation')
            value = demangle(value).split('.llvm.')[0]
            if k == 4 and local(dest):
                key = definition(ob, ob.relocations(i)[t][1], index)
                require(resolved.setdefault(dest, key) == key, 'callee alias mismatch')
                if dest not in bodies:
                    bodies[dest] = inspect_body(*key, dest, im, node)
        normalized.append((f, (typ, value)))
    require(len(set(resolved.values())) == len(resolved), 'callee split')
    report.update(pc32=refs, bodies=bodies)
    return ((name, code, normalized), 'literals'), report


def build(root, im, node):
    accepted, reports = {}, {}
    for mode, h in [('json', H), ('rmp', R)]:
        accepted[h], reports[mode] = capture(root, im, node, mode, h)
    rows, data = rust.records(im, accepted, b'')
    return dict(rust.pack(rows), reports=reports), data


def json_fields(doc, im, node, data, fields, pc):
    require(im.at(0x28c06e0+319, 1) == b'\xe8' and im.operand(0x28c06e0, 320) == H, 'caller')
    # Keep both read.rs line mismatches. Validate them independently of the exact PC32 pass.
    drift = {3564, 3612}
    require({int(t) for t in pc} == {f['offset'] for f in fields if f['kind'] == 2}, 'PC32 set')
    for t in sorted(drift):
        q = pc[str(t)]
        a = im.operand(H, t)
        n = int.from_bytes(im.at(a+8, 8), 'little')
        require(a == 0x64229e8 and q['kind'] == 'location' and q['strings'] == [b'src/read.rs'.hex()]
                and im.at(im.pointers[a], n).endswith(b'/src/read.rs')
                and q['raw'] == '00'*16+'5502000009000000'
                and im.at(a, 8) == bytes(8) and im.at(a+16, 8).hex() == '3a02000009000000', 'read.rs drift')
        print('location mismatch', t, hex(a), 'src/read.rs object 597:9 target 570:9')
    exact = {t:q for t, q in pc.items() if int(t) not in drift}
    kept = [f for f in fields if f['offset'] not in drift]
    referents.verify({str(H):exact}, im, node, helper_rows={H:dict(fields=kept, code=data.hex())},
                     location=b'src/')
    require(pc['1776']['strings'] == [x.hex() for x in KEYS] and im.operand(H, 1776) == 0x643e5d8
            and not rust.refers(im, H, 1776, ('strings', [x.hex() for x in reversed(KEYS)])), 'field order')
    for t in (3033, 3062):
        require(pc[str(t)]['strings'] == [LABEL.hex()] and im.operand(H, t) == 0x6422588 and
                not rust.refers(im, H, t, ('strings', [LABEL.replace(b'3 elements', b'2 elements').hex()])),
                'expectation')
    for t in (3040, 3069, 3525):
        dest = im.pointers[im.operand(H, t)+24]
        require(dest == (0x292db30 if t == 3525 else 0x5c4f180), 'vtable method')
        print('vtable', t, hex(dest), pc[str(t)]['method'])
    require(im.at(im.operand(0x292db30, 14), 41) == LABEL[:41], 'visitor label')
    masked = {f['offset']+i for f in fields for i in range(4)}
    negative = bytearray(data)
    for t, byte in doc['slice_deltas']:
        require(t not in masked and data[t] != byte, 'slice control byte')
        negative[t] = byte
    require(len(doc['slice_deltas']) == 12 and digest(negative) == doc['slice_sha256'] and
            compare(negative, im.body(H), fields)['equal_non_relocation_bytes'] == 3540, 'SliceRead control')
    print('SliceRead fixed differences', doc['slice_deltas'])


def rmp_fields(im, node, data, fields, pc):
    require(im.at(0x286e2f0+149, 1) == b'\xe8' and im.operand(0x286e2f0, 150) == R, 'RMP caller')
    referents.verify({str(R):pc}, im, node, helper_rows={R:dict(fields=fields, code=data.hex())},
                     location=b'src/')
    require({int(t):len(q['offsets']) for t, q in pc.items() if q['kind'] == 'table'} ==
            {161:225, 239:18, 555:225}, 'dispatch widths')
    require({int(t) for t, q in pc.items() if q.get('strings') == [LABEL.hex()]} == {3245, 5698},
            'RMP descriptor sites')
    require({int(t) for t, q in pc.items() if q.get('strings') == [b'failed to fill whole buffer'.hex()]}
            == {85, 3422, 4905, 5898, 5963, 6800}, 'short reads')
    require({key.hex() for key in KEYS} <= {q.get('raw') for q in pc.values()}, 'field names')
    require(im.operand(R, 3702) == 0x25d5790 and im.at(im.operand(0x25d5790, 3), 11) == b'Unvalidated',
            'initial_wei wrapper')
    require(all(im.operand(R, t) == 0x1a6c5e0 for t in (751, 2579)), 'profile calls')


def replay(doc, data, im, node):
    rows = rust.unpack(doc)
    require(doc['target_sha256'] == rust.SHA and not rust.reused(rows) and
            [(r['start'], r['end']) for r in rows] == [(R, 0x1bae28a), (H, 0x1e0b56c)], 'selection')
    stats = rust.measure(im, rows, data)
    print('parents', stats)
    require(stats['raw_equal'] == 10990 and stats['bytes'] == 11702 and stats['checked_operands'] == 39, 'comparison totals')
    for r in rows:
        h = r['start']
        mode = 'json' if h == H else 'rmp'
        tag = 'read::StrRead' if h == H else 'ReadRefReader'
        require(tag in r['symbol'] and rust.types(r) == ['CValidatorAction'], 'variant')
        report = doc['reports'][mode]
        at = r['source_offset']
        body = data[at:at+r['end']-h]
        fields, pc = r['relocations'], report['pc32']
        if h == H:
            json_fields(report, im, node, body, fields, pc)
        else:
            rmp_fields(im, node, body, fields, pc)
        compare_calls(report, im, node, body, fields, h, r)


def compare_calls(doc, im, node, data, fields, h, r):
    masked = {f['offset']+i for f in fields for i in range(4)}
    require(len(masked) == 4*len(fields) and max(masked) == len(data)-1, 'mask extent')
    for t in (0, max(set(range(len(data)))-masked)):
        require(not compare(unwind.flip(data, t), im.body(h), fields)['relocation_qualified'], 'fixed flip')
    calls = Counter()
    for f, ref in zip(fields, r['refers'], strict=True):
        t, k = f['offset'], f['kind']
        if k == 2:
            continue
        a = im.operand(h, t)
        dest = im.pointers.get(a, 0) if k == 9 else a
        if k == 4 and local(dest):
            calls[dest] += 1
        print('call', t, k, hex(a), hex(dest), ref[1])
    if h == H:
        for pair, dest in [((803, 1426), 0x1e3e5e0), ((892, 1177), 0x1f68480), ((1003, 2172), 0x1d772e0)]:
            require(all(im.operand(H, t) == dest for t in pair) and calls[dest] == 2, 'field calls')
        require(sum(calls.values()) == 29 and Counter(f['kind'] for f in fields) == {2:32, 4:42, 9:17},
                'relocation counts')
    else:
        require(sum(calls.values()) == 25 and Counter(f['kind'] for f in fields) == {2:40, 4:37, 9:18},
                'RMP relocation counts')
    require(set(map(int, doc['bodies'])) == {h, *calls} and len(calls) == (12 if h == H else 10), 'direct coverage')
    print('in-lane direct sites', sum(calls.values()), 'relocations', Counter(f['kind'] for f in fields))
    for a, row in doc['bodies'].items():
        h = int(a)
        require(row['target_sha256'] == digest(im.body(h)) and row['target_size'] == len(im.body(h)),
                'target extent')
        if h in (0x1d75420, 0x1f68480):
            require((row['size'], len(im.body(h))) == ((207, 102) if h == 0x1d75420 else (5579, 5739)),
                    'unexpected helper extent')
            print('extent miss', hex(h), row['size'], len(im.body(h)))
            continue
        f = node.fdes[h]
        lsda = node.frame(h)['lsda'] or b''
        require(row['size'] == len(im.body(h)) and row['placed_fde'] == node._record_bytes(f['fde']).hex()
                and row['cie'] == node._record_bytes(f['cie']).hex() and (row['lsda'] or '') == lsda.hex(),
                'unwind')
        print('body', hex(h), row['size'], row['raw'], row['fixed'], 'FDE/LSDA',
              len(row['placed_fde'])//2, len(lsda))


def rmp_control(root, im):
    hits = []
    paths = sorted((root/'rmp'/rust.TRIPLE/'release/deps').glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o'))
    require(len(paths) == 24, 'MessagePack CGUs')
    for path in paths:
        for name, code, fields in rust.read_object(path)[0]:
            if ('any_inner' in name and 'CValidatorAction' in name and
                    any(k == 'strings' and LABEL.hex() in a for _, (k, a) in fields)):
                hits.append(code)
    code, = hits
    target = im.body(0x1bac420)
    require((len(code), len(target)) == (7668, 7786), 'MessagePack control')
    print('MessagePack 0x1bac420 extent miss', len(code), len(target), digest(code), digest(target))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--objects', type=Path)
    p.add_argument('--rmp', type=Path)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data, uw.TARGET_NAMES)
    print('node #115', rust.SHA)
    report, bodies = HERE/'comparison.json', HERE/'bodies.bin'
    if args.rmp:
        rmp_control(args.rmp, im)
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
        register(im, saved, HERE, 'node115-re005-register-')
