"""RE-005 #3912. Buffered ValidatorL1VoteAction::ModifyAqav2, node #115."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-buffered-2097210'))
from buffered import compare, demangle, digest, encode, frame, require, rust, uw, unwind
from imports import definition, exports, local
import referents


TARGETS = {'json': 0x214fe50, 'rmp': 0x2159540}
LABEL = b'struct variant ValidatorL1VoteAction::ModifyAqav2 with 5 elements'
KEYS = {b'token', b'technicalStaker', b'treasuryStaker', b'treasuryEvmAddress', b'evmRebalanceContract'}


def locate(root, mode, label=LABEL, units=16):
    enum = label.split(b'::')[0].split()[-1].decode()
    paths = sorted((root/mode/rust.TRIPLE/'release/deps').glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o'))
    require(len(paths) == units, 'incomplete build')
    objects = [uw.Object(p.read_bytes()) for p in paths]
    found = []
    for unit, ob in enumerate(objects):
        for names, i, v, n in ob.functions():
            if not any('VariantDeserializer' in name and 'struct_variant' in name and enum in name for name in names):
                continue
            fns = [x for x in rust.read_object(paths[unit])[0] if x[0] in names and
                   any(k == 'strings' and label.hex() in value for _, (k, value) in x[2])]
            if not fns:
                continue
            fn, = fns
            require(v == 0 and len(fn[1]) == n and ob.section(i) == fn[1], 'parent section')
            found.append((unit, i, fn))
    (unit, i, fn), = found
    return objects, unit, i, fn


def inspect_body(ob, i, v, n, h, im, node):
    code, mask = ob.body(i, v, n)
    require(v == 0 and len(ob.section(i)) == n, 'symbol extent')
    fields = [dict(offset=t, kind=k, width=4, addend=a) for t, (k, s, a) in sorted(ob.relocations(i).items())]
    require(mask == tuple((f['offset'], 4) for f in fields), 'mask')
    out = dict(size=n, target_size=len(im.body(h)), sha256=digest(code), target_sha256=digest(im.body(h)))
    if n != out['target_size']:
        return out
    m = compare(code, im.body(h), fields)
    require(m['relocation_qualified'] and
            not compare(unwind.flip(code, 0), im.body(h), fields)['relocation_qualified'], 'body '+hex(h))
    fr = ob.frame(i, v)
    sh, start, end, (cie, _), back = ob._sites[i, v]
    require(fr['range'] == n, 'object frame')
    row = dict(fde_offset=start, cie_offset=back, fde=ob.section(sh)[start:end].hex(),
               cie=cie.hex(), personality=fr['personality'], lsda=fr['lsda'].hex() if fr['lsda'] else None)
    t = node.fdes[h]
    fde, cie = unwind.place(row, t, node.cies[t['cie']]['personality_slot'])
    require(cie == node._record_bytes(t['cie']) and fr['lsda'] == node.frame(h)['lsda'], 'unwind')
    actual = node._record_bytes(t['fde'])
    if fde != actual:
        require(h in (0x21defe0, 0x21def40) and fde[4:] == actual[4:] + bytes(4), 'FDE mismatch '+hex(h))
        out['padding'] = 4
    else:
        frame(node, row, h)
    out.update(raw=m['raw_equal_bytes'], fixed=m['equal_non_relocation_bytes'],
               placed_fde=fde.hex(), cie=cie.hex(), lsda=row['lsda'])
    return out


def capture(root, mode, im, node, *, targets=TARGETS, label=LABEL, keys=KEYS, units=16):
    h = targets[mode]
    objects, unit, i, (name, code, fields) = locate(root, mode, label, units)
    ob = objects[unit]
    require(len(code) == len(im.body(h)), 'parent extent')
    source = {h:dict(code=code.hex(), fields=[f for f, _ in fields])}
    refs = referents.extract(root, mode, helpers={(unit, i):h}, helpers_by_va=source, units=units)[h]
    referents.verify(json.loads(encode({h:refs})), im, node, helper_rows=source)
    observed = {h:inspect_body(ob, i, 0, len(code), h, im, node)}
    idx = exports(objects)
    checked = {}
    edges = []
    normalized = []
    for f, (typ, val) in fields:
        t, k = f['offset'], f['kind']
        require(k == 2 or (f['addend'] == -4 and k in (4, 9)), 'unexpected fixup')
        addr = im.operand(h, t)
        if k == 2:
            r = refs[t]
            typ = r['kind']
            if typ == 'function':
                typ, val = 'symbol', r['name']
            elif typ == 'slices':
                typ, val = 'strings', r['strings']
            elif typ == 'table':
                val = r['offsets']
            elif typ == 'bytes':
                val = r['raw']
            else:
                require(typ in ('location', 'vtable'), 'PC32')
                if typ == 'vtable':
                    edges.append((t, k, addr, im.pointers[addr+24], r['method']))
                typ, val = 'data', None
        else:
            require(typ == 'symbol', 'call symbol')
            val = demangle(val).split('.llvm.')[0]
            dest = im.pointers.get(addr, 0) if k == 9 else addr
            edges.append((t, k, addr, dest, val))
            if k == 4 and local(dest):
                key = definition(ob, ob.relocations(i)[t][1], idx)
                require(checked.setdefault(dest, key) == key, 'conflicting call')
                if dest not in observed:
                    observed[dest] = inspect_body(*key, dest, im, node)
        normalized.append((f, (typ, val)))
    require(set(r['raw'] for r in refs.values() if r['kind'] == 'bytes') >= {s.hex() for s in keys}, 'keys')
    require(len({key for key in checked.values()}) == len(checked), 'split callee')
    print('strict field visitors', mode, Counter(t for _, k, _, _, s in edges if k == 4
                                             for t in ('visit_str', 'visit_byte_buf', 'visit_bytes') if t in s))
    return (demangle(name).split('.llvm.')[0], code, normalized), dict(bodies=observed, edges=edges)


def build(root, im, node):
    kept, reports = {}, {}
    for mode, h in TARGETS.items():
        fn, reports[mode] = capture(root, mode, im, node)
        require(rust.evidence(fn[0], len(fn[1]), fn[2]) == 'literals', 'evidence')
        kept[h] = fn, 'literals'
    records, data = rust.records(im, kept, b'')
    print(rust.measure(im, records, data))
    return dict(rust.pack(records), reports=reports), data


def replay(doc, data, im, node):
    records = rust.unpack(doc)
    require(doc['target_sha256'] == rust.SHA and not rust.reused(records)
            and [r['start'] for r in records] == list(TARGETS.values()), 'selection')
    totals = rust.measure(im, records, data)
    require((totals['bytes'], totals['raw_equal'], totals['checked_operands']) == (10104, 9256, 62), 'sample')
    for r, (mode, h) in zip(records, TARGETS.items(), strict=True):
        source = data[r['source_offset']:r['source_offset']+r['end']-h]
        require(rust.types(r) == ['ValidatorL1VoteAction'] and 'struct_variant' in r['symbol'], 'variant')
        fields = {f['offset']:f for f in r['relocations']}
        refs = {f['offset']:w for f, w in zip(r['relocations'], r['refers'], strict=True)}
        tables = {t:w[1] for t, w in refs.items() if w[0] == 'table'}
        require(sorted(map(len, tables.values())) == [5, 5, 5, 15], 'table boundaries')
        for t, offsets in tables.items():
            require(all(0 <= x < len(source) for x in offsets) and
                    not rust.refers(im, h, t, ('table', offsets[:-1]+[offsets[-1]^1])), 'bad switch control')
        descriptor, = [t for t, w in refs.items() if w == ['strings', [LABEL.hex()]]]
        wrong = LABEL.replace(b'5 elements', b'4 elements')
        require(not rust.refers(im, h, descriptor, ('strings', [wrong.hex()])), 'field count control')
        require(KEYS <= {bytes.fromhex(w[1]) for w in refs.values() if w[0] == 'bytes'}, 'field names')
        require(sum(w == ['strings', [b'field index 0 <= i < 5'.hex()]] for w in refs.values()) == 2,
                'field bound')
        print('descriptor', descriptor, hex(im.operand(h, descriptor)), LABEL)
        masked = {t+d for t in fields for d in range(4)}
        last = max(set(range(len(source))) - masked)
        require(not compare(unwind.flip(source, last), im.body(h), r['relocations'])['relocation_qualified'],
                'last fixed byte control')
        print(mode, 'last fixed byte', last, 'masked suffix', len(source)-last-1)
        report = doc['reports'][mode]
        seen = set()
        inside = Counter()
        for t, k, addr, dest, sym in report['edges']:
            require(t not in seen and fields[t]['kind'] == k and im.operand(h, t) == addr, 'operand')
            seen.add(t)
            if k == 2:
                require(im.pointers[addr+24] == dest and dest in im.ends, 'vtable')
            else:
                require(refs[t] == ['symbol', sym] and (im.pointers.get(addr, 0) if k == 9 else addr) == dest,
                        'callee')
            if k == 4 and local(dest):
                inside[dest] += 1
        require({t for t, f in fields.items() if f['kind'] != 2} <= seen, 'call set')
        require(sum(inside.values()) == (27 if mode == 'json' else 43), 'direct census')
        require(set(map(int, report['bodies'])) == {h, *inside}, 'direct definitions')
        print(mode, hex(h), len(source), Counter(f['kind'] for f in fields.values()),
              'in-lane direct', sum(inside.values()), 'tables', sorted(map(len, tables.values())))
        for a, entry in report['bodies'].items():
            a = int(a)
            require(digest(im.body(a)) == entry['target_sha256'] and entry['target_size'] == len(im.body(a)),
                    'target extent')
            if 'fixed' not in entry:
                require((a, entry['size'], len(im.body(a))) == (0x2120430, 302, 423), 'unknown miss')
                print(hex(a), 'extent miss', entry['size'], len(im.body(a)))
                continue
            fr = node.fdes[a]
            lsda = node.frame(a)['lsda']
            actual = node._record_bytes(fr['fde'])
            placed = bytes.fromhex(entry['placed_fde'])
            if 'padding' in entry:
                require(a in (0x21def40, 0x21defe0) and placed[4:] == actual[4:]+bytes(4)
                        and int.from_bytes(placed[:4], 'little') == len(actual), 'frame padding')
            else:
                require(placed == actual, 'placed FDE')
            require(node._record_bytes(fr['cie']).hex() == entry['cie']
                    and (lsda.hex() if lsda else None) == entry['lsda'], 'CIE/LSDA')
            print(hex(a), entry['size'], entry['raw'], entry['fixed'], 'padding', entry.get('padding', 0))
    print(totals)


def index_reader(root, doc, im, node):
    # A separate integer reader changes the token adapter and map FDE in the same build.
    fn, report = capture(root, 'rmp', im, node)
    rows, data = rust.records(im, {TARGETS['rmp']:(fn, 'literals')}, b'')
    stored = rust.unpack(doc)[1]
    for key in rust.SOURCE:
        if key != 'source_offset':
            require(encode(rows[0][key]) == encode(stored[key]), 'index parent '+key)
    old = doc['reports']['rmp']
    require(encode(report['edges']) == encode(old['edges']), 'index edges')
    for h, entry in report['bodies'].items():
        previous = old['bodies'][str(h)]
        if h == 0x2120430:
            require((entry['size'], entry['raw'], entry['fixed']) == (423, 391, 391), 'token adapter')
        elif h == 0x21defe0:
            require(previous['padding'] == 4 and 'padding' not in entry and
                    all(entry[k] == previous[k] for k in entry if k != 'placed_fde'), 'map end')
        else:
            require(entry == previous, 'index callee '+hex(h))
        require('fixed' in entry and 'padding' not in entry, 'incomplete direct comparison')
        if h in (0x2120430, 0x21defe0):
            print('index build', hex(h), entry)
    objects, unit, i, _ = locate(root, 'rmp')
    ob = objects[unit]
    idx = exports(objects)
    adapters = {definition(ob, ob.relocations(i)[t][1], idx) for t in (960, 1869)}
    (q, j, _, _), = adapters
    inner = set()
    for t, (k, s, a) in sorted(q.relocations(j).items()):
        dest = im.operand(0x2120430, t)
        name = demangle(q.symbol(s))
        require(a == -4, 'token addend')
        if t in (88, 119, 150):
            require(k == 4 and dest == 0x1fefb90 and 'usize' in name, 'integer call')
            inner.add(definition(q, s, idx))
        elif t == 419:
            require((k, dest, name) == (4, 0x63f0a50, '_Unwind_Resume'), 'token resume')
        else:
            require((k, dest, name) == (9, 0x64df4a0, '_rjem_sdallocx'), 'token free')
        print('token', t, k, hex(dest), name)
    key, = inner
    child = inspect_body(*key, 0x1fefb90, im, node)
    require((child['size'], child['target_size']) == (610, 595), 'integer control')
    print('integer extent miss', hex(0x1fefb90), child)


def register(im, doc, directory=HERE, prefix='node115-re005-aqav2-'):
    path = HERE.parent/'RE-005-i3912-decoders-unit-layouts/rebuild.py'
    spec = importlib.util.spec_from_file_location('layouts', path)
    layouts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(layouts)
    layouts.REL = directory.relative_to(layouts.ROOT).as_posix()
    layouts.BODIES = layouts.REL+'/bodies.bin'
    layouts.RECORDS = layouts.REL+'/comparison.json'
    layouts.PREFIX = prefix
    rows = rust.unpack(doc)
    require(all(w['component'] == 'action-wire' and w['dependency'] == 'vendored-crates'
                for w in layouts.windows(im, rows)), 'dependency allocation')
    print('registered', layouts.register(im, rows))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--index', type=Path)
    parser.add_argument('--control', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    print('node #115', rust.SHA)
    node = uw.Image(im.data, uw.TARGET_NAMES)
    report, bodies = HERE/'comparison.json', HERE/'bodies.bin'
    if args.control:
        for mode, h in TARGETS.items():
            _, _, _, (name, code, fields) = locate(args.control, mode)
            require(len(code) == (4844 if mode == 'json' else 6268) and len(code) != len(im.body(h)),
                    'control extent')
            visitors = Counter(t for _, (k, s) in fields if k == 'symbol' for t in
                               ('visit_str', 'visit_byte_buf', 'visit_bytes') if t in s)
            print('permissive field visitors', mode, visitors)
            print('permissive', mode, hex(h), len(code), len(im.body(h)), digest(code), demangle(name))
    if args.objects:
        doc, data = build(args.objects, im, node)
        payload = encode(doc)
        if args.write:
            replay(json.loads(payload), data, im, node)
            report.write_bytes(payload)
            bodies.write_bytes(data)
        require(data == bodies.read_bytes() and payload == report.read_bytes(), 'object drift')
    else:
        require(not args.write, 'need objects')
    doc = json.loads(report.read_bytes())
    replay(doc, bodies.read_bytes(), im, node)
    print(digest(report.read_bytes()), digest(bodies.read_bytes()))
    if args.index:
        index_reader(args.index, doc, im, node)
    if args.register:
        register(im, doc)
