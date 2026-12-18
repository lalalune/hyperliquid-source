"""Static RE-005 #3912 CSignerAction::VoteJail comparison for node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-modify-aqav2-214fe50'))
from aqav2 import (definition, demangle, exports, inspect_body, locate, capture, compare, digest, encode, local, register, require,
                   rust, uw, unwind)

TARGETS = {'json': 0x2186290, 'rmp': 0x218bdf0}
LABEL = b'struct variant CSignerAction::VoteJail with 2 elements'
KEYS = (b'signer', b'jail_until')
FIELDS = {
    'json': {0x21224d0: ('User', [1099, 1415]), 0x2123e30: ('Time', [981, 1875])},
    'rmp': {0x211f110: ('User', [1262, 1524]), 0x2126100: ('Time', [1129, 1639])},
}


def nested(root, mode, im, node, report):
    objects,u,i,_ = locate(root,mode,LABEL,24)
    ob = objects[u]
    idx = exports(objects)
    result = {}
    for addr,(ty,sites) in FIELDS[mode].items():
        (q,j,v,n), = {definition(ob, ob.relocations(i)[t][1], idx) for t in sites}
        names, = [names for names,sec,w,size in q.functions() if (sec,w,size) == (j,v,n)]
        visitors = sorted(demangle(s).split('.llvm.')[0] for s in names)
        print('adapter',hex(addr),n,'aliases',visitors)
        require(inspect_body(q,j,v,n,addr,im,node) == report['bodies'][addr], 'adapter identity')
        values = {name.split('family_b::')[-1].split(' as ')[0] for name in visitors}
        if ty == 'User':
            require(values == {'User','CSigner'}, 'signer aliases')
            target = 0x2122e30 if mode == 'json' else 0x2125310
        else:
            require(values == {'Time'}, 'Time definition')
            target = 0x21d2100 if mode == 'json' else 0x21d2280
        children = set()
        fields = []
        for t,(k,s,a) in sorted(q.relocations(j).items()):
            name = demangle(q.symbol(s)).split('.llvm.')[0]
            dest = im.operand(addr,t)
            require(a == -4, 'adapter addend')
            if dest == target:
                require(k == 4, 'direct child')
                children.add(definition(q,s,idx))
            elif k == 9:
                require((dest,name) == (0x64df4a0,'_rjem_sdallocx'), 'box free')
            else:
                require((k,dest,name) == (4,0x63f0a50,'_Unwind_Resume'), 'resume')
            print('nested field', t,k,hex(dest),name)
            fields.append((dict(offset=t,kind=k,width=4,addend=a),('symbol',name)))
        child, = children
        row = inspect_body(*child,target,im,node)
        print('child',hex(target),row)
        if ty == 'Time':
            require(row['target_size'] == 383 and row['size'] == (473 if mode == 'json' else 509),
                    'Time child control')
            result[addr] = ((visitors[0],q.section(j),fields),TARGETS[mode])
        else:
            require('fixed' in row and 'padding' not in row, 'Address child')
    return result


def extract(root, im, node):
    functions, reports = {}, {}
    for mode, h in TARGETS.items():
        fn, reports[mode] = capture(root, mode, im, node, targets=TARGETS,
                                    label=LABEL, keys=KEYS, units=24)
        require(rust.evidence(fn[0], len(fn[1]), fn[2]) == 'literals', 'literal evidence')
        functions[h] = fn, 'literals'
        functions.update(nested(root,mode,im,node,reports[mode]))
    # Keep the original parent offsets when adding the two called wrappers.
    _, parents = rust.records(im, {h:functions[h] for h in TARGETS.values()}, b'')
    rows, data = rust.records(im, functions, parents)
    return encode(dict(rust.pack(rows), reports=reports)), data


def verify_frames(im, node, report, h, inside):
    bodies = report['bodies']
    require(set(map(int, bodies)) == {h, *inside}, 'direct definitions')
    for key, entry in bodies.items():
        addr = int(key)
        require(len(im.body(addr)) == entry['size'] == entry['target_size'] and
                digest(im.body(addr)) == entry['target_sha256'], 'FDE extent')
        target = node.fdes[addr]
        actual = node._record_bytes(target['fde'])
        placed = bytes.fromhex(entry['placed_fde'])
        lsda = node.frame(addr)['lsda']
        require(node._record_bytes(target['cie']).hex() == entry['cie'] and
                (lsda.hex() if lsda else None) == entry['lsda'], 'CIE / LSDA')
        if addr == 0x21def40:
            require(entry['padding'] == 4 and placed[4:] == actual[4:] + bytes(4)
                    and int.from_bytes(placed[:4], 'little') == len(actual), 'map padding')
        else:
            require(placed == actual and 'padding' not in entry, 'FDE bytes')
        print(hex(addr), entry['size'], entry['raw'], entry['fixed'],
              'FDE', len(actual), 'LSDA', len(lsda or b''), 'extra', entry.get('padding', 0))


def replay(doc, data, im, node):
    rows = rust.unpack(doc)
    require(doc['target_sha256'] == rust.SHA and not rust.reused(rows)
            and [r['start'] for r in rows] == [0x2123e30,0x2126100,*TARGETS.values()], 'selection')
    totals = rust.measure(im, rows, data)
    require((totals['bytes'], totals['raw_equal'], totals['checked_operands']) ==
            (7074, 6402, 53), 'sample')
    print(totals)
    for r in rows[:2]:
        h = r['start']
        dest = 0x21d2100 if h == 0x2123e30 else 0x21d2280
        expected = [63,130,196] if h == 0x2123e30 else [66,135,221]
        calls = [f['offset'] for f in r['relocations'] if im.operand(h,f['offset']) == dest]
        require(calls == expected and len(im.body(dest)) == 383, 'Time target')
        print('Time child extent mismatch',hex(h),calls,hex(dest),383)
    for r, (mode, h) in zip(rows[2:], TARGETS.items(), strict=True):
        require(rust.types(r) == ['CSignerAction'] and 'struct_variant' in r['symbol'], 'owner')
        caller, site = (0x2a6cf60, 174) if mode == 'json' else (0x2a6d0b0, 177)
        require(im.at(caller+site-1, 1) == b'\xe8' and im.operand(caller, site) == h, 'incoming call')
        fields = {f['offset']: f for f in r['relocations']}
        refs = dict(zip(fields, r['refers'], strict=True))
        text = [v for k, v in refs.values() if k == 'strings']
        require(text.count([LABEL.hex()]) == 1 and
                text.count([b'field index 0 <= i < 2'.hex()]) == 2, 'count')
        keys = [s.hex() for s in KEYS]
        key_sites = [t for t, ref in refs.items() if ref == ['strings', keys]]
        require(len(key_sites) == 2 and all(im.operand(h,t) == 0x6446430 and
                not rust.refers(im,h,t,('strings',keys[::-1])) for t in key_sites), 'key order')
        t, = [t for t, ref in refs.items() if ref == ['strings', [LABEL.hex()]]]
        wrong = LABEL.replace(b'2 elements', b'3 elements')
        require(im.operand(h,t) == 0x642ba28 and
                not rust.refers(im,h,t,('strings',[wrong.hex()])), 'descriptor')
        print(mode, 'caller', hex(caller), site, 'descriptor', t, 'keys', key_sites)
        (t, offsets), = [(t, v) for t, (k, v) in refs.items() if k == 'table']
        require(len(offsets) == 15 and all(0 <= x < len(im.body(h)) for x in offsets)
                and not rust.refers(im,h,t,('table',offsets[:-1]+[offsets[-1]^1])), 'table')
        start = r['source_offset']
        code = data[start:start+r['end']-h]
        covered = {t+j for t in fields for j in range(4)}
        last = max(set(range(len(code)))-covered)
        for pos in (0, last):
            require(not compare(unwind.flip(code,pos), im.body(h),
                                r['relocations'])['relocation_qualified'], 'fixed flip')
        print('table', hex(im.operand(h,t)), offsets, 'last fixed', last)
        report = doc['reports'][mode]
        inside = Counter()
        seen = set()
        for t, k, addr, dest, sym in report['edges']:
            require(t not in seen and im.operand(h,t) == addr and fields[t]['kind'] == k, 'edge')
            seen.add(t)
            if k == 2:
                require(im.pointers[addr+24] == dest and dest in im.ends, 'vtable')
            else:
                require(refs[t] == ['symbol', sym] and
                        (im.pointers.get(addr,0) if k == 9 else addr) == dest, 'call')
                if k == 4 and local(dest):
                    inside[dest] += 1
        require({t for t,f in fields.items() if f['kind'] != 2} <= seen, 'call set')
        require(sum(inside.values()) == (15 if mode == 'json' else 27), 'direct count')
        for dest, (name, sites) in FIELDS[mode].items():
            matches = [t for t,k,a,d,s in report['edges'] if k == 4 and d == dest and
                       'family_b::'+name+' as ' in s]
            require(matches == sites, 'field calls')
            print(name, hex(dest), matches)
        print('in-lane', sum(inside.values()), 'fields', Counter(f['kind'] for f in fields.values()))
        verify_frames(im,node,report,h,inside)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data, uw.TARGET_NAMES)
    print('RE-005 #3912 node #115', rust.SHA)
    records, bodies = HERE/'comparison.json', HERE/'bodies.bin'
    if args.objects:
        payload, data = extract(args.objects,im,node)
        if args.write:
            replay(json.loads(payload),data,im,node)
            records.write_bytes(payload)
            bodies.write_bytes(data)
        require(payload == records.read_bytes() and data == bodies.read_bytes(), 'build drift')
    else:
        require(not args.write, 'need objects')
    doc = json.loads(records.read_bytes())
    replay(doc,bodies.read_bytes(),im,node)
    print(digest(records.read_bytes()), digest(bodies.read_bytes()))
    if args.register:
        register(im,doc,HERE,'node115-re005-vote-jail-')
