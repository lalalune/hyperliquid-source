"""RE-008 #3926. Construct a Task channel and submit a boxed worker."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
fw = runpy.run_path('research/work-items/RE-008-i3926-in-msg-drop-5a5ba50/census.py')
g, uw, base, require, compare, digest, rpc = (fw[k] for k in ('g', 'uw', 'base', 'require', 'compare', 'digest', 'rpc'))
WINDOW_PREFIX = 'node115-re008-in-msg-launch-'
BUILD, DROP, TABLE = fw['CTOR'], fw['BUILD'], fw['TABLE']
ALLOC, ALIGNED, COPY, FAIL, PANIC, RESUME = (rpc[k] for k in ('ALLOC', 'ALIGNED', 'COPY', 'FAIL', 'PANIC', 'RESUME'))
INPUT, RX, TX, INNER, LINKS = 0x5a56dc0, fw['RX'], 0x5a3a4a0, 0x5a442b0, fw['LINKS']
SPAWN, CHANNEL, WORKER = 0x64e1750, 0x455280, 0x455570
SLOTS = {**g['SLOTS'], SPAWN: 0x15d63c0}
ROLES = {**g['ROLES'], SPAWN: 'spawn', DROP: 'server..launch..', INPUT: 'server..Input',
         TX: 'UnboundedSender$LT$messages..Task', INNER: 'ArcInner'}
EDGES = [ALLOC, ALIGNED, COPY, ALLOC, CHANNEL, ALLOC, COPY, WORKER, TABLE, SPAWN, FAIL, FAIL, FAIL, FAIL,
         DROP, INPUT, PANIC, RX, TX, PANIC, INNER, PANIC, LINKS, INPUT, RESUME, PANIC]
LAYOUT = fw['LAYOUT']


def functions(path):
    # Some internal Qc helpers occur in multiple units. Only bind unique definitions.
    result = {}
    for file in sorted(path.glob('server.server.*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        for names, sec, pos, n in obj.functions():
            for name in names:
                if pos == 0:
                    result[name] = None if name in result else (obj, sec, n)
    return result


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
    require('drop_in_place$LT$server..launch..' in drop and 'FnOnce40call_once' in call, 'callbacks')
    print('compiled table', LAYOUT.hex(), drop, call)
    return drop, call


def measure(node, im, funcs, linked, bindings, va, name):
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(va)
    frame = node.frame(va)
    require(size == len(raw) == len(target) == frame['range'], name)
    require(not uw.differences(obj.frame(sec, 0), frame), 'object frame')
    require(not uw.differences(linked.frame(linked.symbols[name]), frame), 'linked frame')
    placed = bytearray(raw)
    fields, mask = [], {}
    for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), EDGES, strict=True):
        expected = 2 if dest in (CHANNEL, WORKER, TABLE) else 9 if dest in SLOTS else 4
        require(kind == expected and add == -4 and raw[off:off+4] == bytes(4), 'RELA')
        if kind == 2:
            section, delta = obj.place((kind, idx, add))
            start = delta+4
            data = im.at(dest, 32 if dest == TABLE else 16)
            require(obj.section(section)[start:start+len(data)] == data, 'data reference')
            ref = obj.section_name(section)+'+'+str(start)
        else:
            ref = g['symbol'](obj, idx)
            require(ROLES[dest] in ref, ref)
        require(bindings.setdefault(dest, ref) == ref, 'inconsistent symbol')
        require(im.operand(va, off) == dest, 'target edge')
        fields.append(dict(offset=off, width=4, kind=kind, addend=add))
        struct.pack_into('<i', placed, off, dest+add-va-off)
        mask.update({i: (off, dest) for i in range(off, off+4)})
        print(hex(va), hex(off), kind, hex(dest), ref)
    result = compare(raw, target, fields)
    require(placed == target and result['relocation_qualified'], 'prediction')
    for i in range(size):
        changed = bytearray(target)
        changed[i] ^= 1
        passed = compare(raw, changed, fields)['relocation_qualified']
        require(passed == (i in mask), 'mask control')
        if passed:
            off, dest = mask[i]
            require(base['destination'](changed, va, off) != dest, 'destination control')
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, target, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print(hex(va), digest(raw), digest(target), result)
    print('object and linked unwind', digest(frame['cie']), frame['cfa'].hex(), frame['lsda'] and frame['lsda'].hex(), frame['sites'])
    print('rejected', size, 'bit flips and both extent mutations')
    return raw, dict(start=va, end=va+size, source_offset=0, symbol=name, source_body_sha256=digest(raw),
                     target_body_sha256=digest(target), comparison=result, relocations=fields,
                     destinations=EDGES, sites=frame['sites'])


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    fw['owner'](node, im)
    rpc['inputs'](node, im)
    funcs = functions(path/'probe')
    linked = uw.Image((path/'probe/server').read_bytes())
    drop, call = table(funcs, linked)
    bindings = {}
    raw, row = measure(node, im, funcs, linked, bindings, BUILD, 'forward')
    require(len(raw) == 824 and len(row['sites']) == 12 and bindings[DROP] == drop, 'capture drop')
    addr = linked.symbols['forward']
    actual = linked.body(addr, len(raw))
    require(compare(actual, im.body(BUILD), row['relocations'])['relocation_qualified'], 'linked')
    for field, dest in zip(row['relocations'], EDGES, strict=True):
        if field['kind'] == 4 and dest != RESUME:
            require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[dest]],
                    bindings[dest])
    for va, ref in [(fw['CALL'], call), *((v, bindings[v]) for v in (DROP, INPUT, RX, TX, INNER, LINKS))]:
        obj, sec, length = funcs[ref]
        print('boundary', ref, length, digest(obj.section(sec)), hex(va), len(im.body(va)), digest(im.body(va)))
    for kind in ['parameter', 'four']:
        obj, sec, size = functions(path/kind)['forward']
        require(size == 824 and sorted(obj.relocations(sec)) == [f['offset'] for f in row['relocations']],
                'control fields')
        offsets = compare(obj.section(sec), im.body(BUILD), row['relocations'])['non_relocation_difference_offsets']
        frame = obj.frame(sec, 0)
        diff = uw.differences(frame, node.frame(BUILD))
        print(kind, size, digest(obj.section(sec)), offsets, diff, frame['cfa'].hex())
        if kind == 'four':
            require(obj.section(sec) == raw and diff == ['cfa'] and
                    frame['cfa'] == node.frame(BUILD)['cfa']+bytes(4), 'frame control')
        else:
            require(offsets == [0x1fe] and not diff, 'parameter control')
    return raw, dict(target_sha256=base['SHA'], records=[row])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == BUILD and row['end'] == BUILD+824 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'RPC')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus in_msg forwarder construction (0x5a79040)', start=BUILD, end=BUILD+824,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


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
