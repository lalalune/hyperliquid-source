"""RE-008 #3926. Reproduce four previously separate observations in one Rust link."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone as cs

PACKETS = Path('research/work-items')
new = runpy.run_path(str(PACKETS/'RE-008-i3926-validator-create-595e810/census.py'))
old = new['previous']
uw, base, require, compare, digest, symbol = (new[k] for k in ('uw', 'base', 'require', 'compare', 'digest', 'symbol'))
parent, create, pending, inner = (old[k] for k in ('BUILD', 'CREATE', 'DROP', 'INNER'))
writer = 0x59538f0
rules = old['RULES'][:2] + [(old['RULES'][2][0], 'ArcInner.*base..Root', inner, 439,
          [('daily_liner..DailyLiner', 4, writer) if edge == old['writer'] else edge
           for edge in old['inner_edges']])]


def saved():
    for packet in (old, new):
        pool = (packet['HERE']/'bodies.bin').read_bytes()
        report = json.loads((packet['HERE']/'census.json').read_bytes())
        require(report['target_sha256'] == base['SHA'], 'digest')
        for row in report['records']:
            off, length = row['source_offset'], row['end']-row['start']
            body = pool[off:off+length]
            require(digest(body) == row['source_body_sha256'], 'body')
            yield row['start'], (row, body)


def trace(raw):
    return [(i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in
            cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(raw, inner) if i.address < inner+0x9a]


def stream_control(node, im, path):
    funcs, _ = new['get_create'](path)
    linked = uw.Image((path/'node').read_bytes())
    reg, release, stream = 0x5954530, 0x64e10a0, 0x5951600
    free, resume, panic = new['FREE'], new['RESUME'], new['PANIC']
    require(node.slots[release] == '0x1570bf0', 'registration slot')
    print('writer variant', hex(release), node.slots[release])
    for pat, size in [('base..Pending', 52), ('ArcInner$LT$base..Root', 435)]:
        key, = [k for k in funcs if pat in k]
        o, s, n = funcs[key]
        require(size == n, key)
        print('variant mismatch', key, n, digest(o.section(s)))
    names = {stream: 'record_writer..RecordWriter', release: 'registration..Registration',
             reg: 'registration..Registration', free: '_rjem_sdallocx',
             resume: '_Unwind_Resume', panic: 'panic_in_cleanup'}
    symbol_writer, = [k for k in funcs if 'drop_in_place$LT$node115_base..daily_liner..DailyLiner' in k]
    bound = {writer: symbol_writer}
    for va, edges in [(writer, [stream, free, release, free, free, reg, panic, free, resume]),
                      (reg, [release, free, free, resume])]:
        name = bound[va]
        obj, sec, n = funcs[name]
        raw = obj.section(sec)
        original = im.body(va)
        addr = linked.symbols[name]
        actual = linked.body(addr, n)
        require(len(original) == n == len(raw), va)
        frame = node.frame(va)
        status = [uw.cause(f, frame) for f in (obj.frame(sec, 0), linked.frame(addr))]
        fields = []
        for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), edges, strict=True):
            ref = symbol(obj, idx)
            require(kind == (4 if dest in (stream, reg, resume) else 9) and add == -4, ref)
            require(names[dest] in ref and bound.setdefault(dest, ref) == ref, ref)
            require(im.operand(va, off) == dest, 'writer operand')
            if dest in (stream, reg):
                require(base['destination'](actual, addr, off) == linked.symbols[ref], ref)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add))
            print('writer edge', hex(off), kind, add, ref, hex(dest))
        result = compare(raw, original, fields)
        require(result['relocation_qualified'] and compare(actual, original, fields)['relocation_qualified'], va)
        require(all(s in ('equal', 'padding') for s in status), status)
        print('writer variant', hex(va), digest(raw), digest(original), status, result)
    for va in (stream, release):
        dest = va if va == stream else 0x1570bf0
        addr = linked.symbols[bound[va]]
        size = linked.frame(addr)['range']
        require(size != len(im.body(dest)), 'revisit writer dependency')
        print('unmatched writer dependency', hex(dest), size, len(im.body(dest)))


def main(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    expected = dict(saved())
    print('Linux x86-64 #115', base['SHA'])
    probe = path/'probe'
    funcs, constructor = new['get_create'](probe)
    linked = uw.Image((probe/'node').read_bytes())
    new['dependencies'](node, im, probe, linked, funcs, constructor)
    names = {create: constructor}
    b, objects = old['b'], old['objects'](probe)
    target = b['Target']()
    for rule in rules:
        record, body = b['analyze'](target, objects, *rule)
        names[rule[2]], _, _ = b['pick'](objects, *rule[1:4])
        require(body == expected[rule[2]][1], 'old packet')
    total = [0, 0, 0]
    bound = names.copy()
    for va in (parent, create, pending, inner):
        row, reference = expected[va]
        name = names[va]
        obj, sec, size = funcs[name]
        raw, original = obj.section(sec), im.body(va)
        require(size == len(original) == len(reference) and raw == reference, 'joint object')
        require(row['target_body_sha256'] == digest(original), 'target')
        addr = linked.symbols[name]
        actual = linked.body(addr, size)
        fields = row['relocations']
        result = compare(raw, original, fields)
        # Both ELFs have already relaxed the TLS instruction. Compare its opcode too.
        offsets = {r["offset"]+i for r in fields for i in range(4)}
        require(result["relocation_qualified"] and all(actual[i] == original[i] for i in range(size)
                if i not in offsets), name)
        statuses = [uw.cause(f, node.frame(va)) for f in (obj.frame(sec, 0), linked.frame(addr))]
        require(statuses == (['padding']*2 if va == parent else ['equal']*2), statuses)
        counts = [size, result['raw_equal_bytes'], result['equal_non_relocation_bytes']]
        total = [a+b for a, b in zip(total, counts)]
        print(hex(va), hex(va+size), name, digest(raw), digest(original), counts, statuses)
        rels = sorted(obj.relocations(sec).items())
        for j, ((off, rel), field) in enumerate(zip(rels, fields, strict=True)):
            kind, idx, add = rel
            require((off, kind, add) == (field['offset'], field.get('kind', field.get('type')), field['addend']), field)
            ref = symbol(obj, idx)
            dest = im.operand(va, off) if kind != 22 else struct.unpack_from('<i', original, off)[0]
            local = base['destination'](actual, addr, off)
            if va == create:
                require(dest == new['EDGES'][j], 'create edge')
                if kind == 22:
                    require('RandomState3new4KEYS' in ref and actual[off-3:off] == original[off-3:off], 'TLS')
                if dest == new['DATA']:
                    new['table'](node, im, linked, obj, rel, local)
                if kind == 9:
                    require(new['SLOTS'][dest] in ref, ref)
            print('field', hex(off), kind, add, ref, hex(dest))
            if (kind == 4 and dest != new['RESUME']) or dest == new['CALLBACK']:
                require(local == linked.symbols[ref] and bound.setdefault(dest, ref) == ref, 'linked callee')
                if va == create and dest not in (inner, pending):
                    new['support'](node, im, linked, funcs, dest, ref)
    require(total == [1918, 1719, 1671], total)
    print('total bytes, raw, outside fields', total)
    o, s, n = funcs[bound[writer]]
    require(n == 352 and len(im.body(writer)) == 163, 'revisit writer')
    print('unmatched writer', hex(writer), n, digest(o.section(s)), len(im.body(writer)), digest(im.body(writer)))
    stream_control(node, im, path/'stream')
    controls, _ = new['get_create'](path/'control')
    for va, pat in [(create, '4node6create17'), (parent, '4node7metrics17'), (pending, 'base..Pending'),
                    (inner, 'ArcInner$LT$base..Root')]:
        key, = [k for k in controls if pat in k]
        o, s, n = controls[key]
        raw = o.section(s)
        target = im.body(va)
        require(len(target) == n, key)
        fields = expected[va][0]['relocations']
        observed = [(i, k, a) for i, (k, _, a) in sorted(o.relocations(s).items())]
        wanted = [(r['offset'], r.get('kind', r.get('type')), r['addend']) for r in fields]
        print('name first', hex(va), n, digest(raw))
        if va != inner:
            require(observed == wanted and raw == expected[va][1], 'unchanged control')
        else:
            require(observed != wanted and raw != expected[va][1], 'cleanup must diverge')
            print('control fields', observed)
            print('original fields', wanted)
            require(trace(target)[4][-1] == 'rsi, qword ptr [rdi + 0x148]' and
                    trace(raw)[4][-1] == 'rsi, qword ptr [rdi + 0x28]', 'first load')
            for tag, body in [('target', target), ('control', raw)]:
                for pc, code, op, args in trace(body):
                    print(tag, hex(pc), code, op, args)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
