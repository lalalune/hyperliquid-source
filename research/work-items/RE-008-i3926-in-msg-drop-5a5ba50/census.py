"""RE-008 #3926. The 152-byte in_msg forwarder and its destructor."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
rpc = runpy.run_path('research/work-items/RE-008-i3926-rpc-update-5ab72c0/census.py')
g, uw, base, require, compare, digest, functions = (rpc[k] for k in
    ('g', 'uw', 'base', 'require', 'compare', 'digest', 'functions'))
BUILD, CTOR, TABLE, CALL = 0x5a5ba50, 0x5a79040, 0x64b8df8, 0x5a35480
RX, LINKS, TX = 0x5a3b0b0, 0x5a3aaf0, 0x5a56e20
COUNT, RESUME, PANIC = g['COUNT'], g['RESUME'], g['PANIC']
g['EDGES'][BUILD] = [RX, COUNT, LINKS, TX, COUNT, LINKS, TX, RESUME, PANIC]
g['ROLES'].update({RX: 'UnboundedReceiver$LT$messages..Task', LINKS: 'server..Links',
                   TX: 'server..Output$LT$messages..Task'})
LAYOUT = struct.pack('<4Q', 0, 152, 8, 0)


def owner(node, im):
    rpc['init']['callers'](node, im)
    base['check_resume'](node, RESUME)
    for slot, addr in [(TABLE, BUILD), (TABLE+24, CALL), (COUNT, 0x5a8c0f0),
                       (PANIC, 0x1680cab), (0x64e74b0, CTOR), (0x64e1750, 0x15d63c0),
                       (0x64df490, 0x141e251), (0x64df480, 0x6355830)]:
        require(node.slots[slot] == hex(addr), hex(slot))
        print('RELATIVE', hex(slot), hex(addr))
    require(im.at(TABLE, 32) == LAYOUT and im.at(0x455570, 16) == b'in_msg forwarder', 'table')
    require(im.at(0x5a79242, 5) == bytes.fromhex('bf98000000'), 'box size')
    require(im.ends[CALL] == 0x5a35f48, 'call shim')
    for va, ins, op, dest in [(CTOR, 0x5a79247, 'ff15', 0x64df480),
                              (CTOR, 0x5a7926f, '488d3d', 0x455570),
                              (CTOR, 0x5a79276, '488d0d', TABLE),
                              (CTOR, 0x5a79285, 'ff15', 0x64e1750),
                              (CTOR, 0x5a79306, 'e8', BUILD),
                              (CALL, 0x5a35dbe, 'e8', BUILD),
                              (CALL, 0x5a35f1c, 'e8', BUILD)]:
        prefix = bytes.fromhex(op)
        require(im.at(ins, len(prefix)) == prefix and
                im.operand(va, ins+len(prefix)-va) == dest, hex(ins))
        print(hex(ins), op, hex(dest))
    site, = [r for r in node.frame(CTOR)['sites'] if r[0] <= 0x5a792ee-CTOR < r[0]+r[1]]
    require(site[2:] == (0x5a792fb-CTOR, 0) and im.operand(CTOR, 0x5a792f0-CTOR) == 0x64df490,
            'box landing pad')
    print('in_msg forwarder', LAYOUT.hex(), 'box LSDA', site)


def table(funcs, linked):
    def read(section, va, size):
        off = linked._offset(section, va)
        return linked.data[off:off+size]

    obj, sec, n = funcs['forward']
    addr = linked.symbols['forward']
    actual = linked.body(addr, n)
    items = []
    for off, r in sorted(obj.relocations(sec).items()):
        if r[0] == 2:
            idx, add = obj.place(r)
            items.append((idx, add+4, base['destination'](actual, addr, off)))
    first, second, last = items
    for (idx, start, ptr), label in [(first, b'forwarded in msg'), (second, b'in_msg forwarder')]:
        require(obj.section(idx)[start:start+16] == label and read('.rodata', ptr, 16) == label, label)
    idx, start, ptr = last
    require(start == 0 and obj.section(idx) == LAYOUT and read('.data.rel.ro', ptr, 32) == LAYOUT, 'vtable')
    rows = obj.relocations(idx)
    require(sorted(rows) == [0, 24], 'table fields')
    names = []
    for off in [0, 24]:
        kind, ref, add = rows[off]
        name = g['symbol'](obj, ref)
        require(kind == 1 and add == 0 and linked.slots[ptr+off] == name, name)
        names.append(name)
    drop, call = names
    require('drop_in_place$LT$server..forward..' in drop and 'FnOnce40call_once' in call, 'callbacks')
    print('compiled table', LAYOUT.hex(), drop, call)
    return drop, call


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    owner(node, im)
    funcs = functions(path/'probe')
    linked = uw.Image((path/'probe/server').read_bytes())
    drop, call = table(funcs, linked)
    bindings = {}
    raw, record = g['measure'](node, im, funcs, linked, bindings, BUILD, drop)
    addr = linked.symbols[drop]
    actual = linked.body(addr, len(raw))
    require(compare(actual, im.body(BUILD), record['relocations'])['relocation_qualified'], 'linked')
    for field, dest in zip(record['relocations'], record['destinations'], strict=True):
        if dest in (RX, LINKS, TX):
            require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[dest]],
                    bindings[dest])
    for va, ref in [(CTOR, 'forward'), (CALL, call), *((v, bindings[v]) for v in (RX, LINKS, TX))]:
        obj, sec, length = funcs[ref]
        print('boundary', ref, length, digest(obj.section(sec)), hex(va), len(im.body(va)), digest(im.body(va)))
    for kind, expected in [('default', 128), ('whole', 83)]:
        control = functions(path/kind)
        sym, _ = table(control, uw.Image((path/kind/'server').read_bytes()))
        obj, sec, n = control[sym]
        require(n == expected, kind)
        sites = obj.frame(sec, 0)['sites']
        rel = sorted(obj.relocations(sec).items())
        print(kind, n, digest(obj.section(sec)), sites, [o for o, _ in rel])
        if kind == 'default':
            require((26, 6, 60, 0) in sites and (26, 6, 60, 0) not in record['sites'], 'extra arc pad')
            for i, ((off, (t, idx, a)), dest) in enumerate(zip(rel, record['destinations'], strict=True)):
                r = record['relocations'][i]
                require(g['symbol'](obj, idx) == bindings[dest] and t == r['kind'] and a == -4 and
                        off == r['offset'] + (5 if i >= 4 else 0), 'default edges')
        else:
            require('server..Input' in g['symbol'](obj, rel[0][1][1]), 'whole input')
    return raw, dict(target_sha256=base['SHA'], records=[record])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
