"""RE-008 #3926. Compare the server's external transaction forwarding poll."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
g = runpy.run_path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
base, uw, digest, require, compare = (g[k] for k in ('base', 'uw', 'digest', 'require', 'compare'))
POLL, DROP, TABLE = (g[k] for k in ('POLL', 'DROP', 'TABLE'))
WINDOW_PREFIX = 'node115-re008-forward-poll-'
JT, ARC, TLS = 0x9399dc, 0x64e4cb8, -0x1130
SLOTS = {
    0x64e1360: (0x1681e80, 'async_fn_resumed_panic'), 0x64e1368: (0x1681e60, '28panic_const_async_fn_resumed'),
    0x64e0510: (0x5ca0d20, 'linux_like8register'), 0x64e0518: (0x5ce91b0, 'register_by_ref'),
    0x64df480: (0x6355830, '_rjem_malloc'), 0x64e0520: (0x5cf3b90, 'context5defer'),
    0x64e6eb0: (0x5a8c0f0, '9drop_slow'), 0x64e72c0: (0x5a8c530, '9drop_slow'),
    0x64e02e8: (0x5c9b050, 'process5abort'), 0x64df490: (0x141e251, 'handle_alloc_error'),
    ARC: (0x5a8e7c0, '9drop_slow'), 0x64e0528: (0x5cf2ff0, 'RestoreOnPending'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
}
DIRECT = {
    0x5819960: '3pop17', 0x58610b0: '6encode17', 0x5a4bfb0: 'messages..Message',
    0x4f12d00: '5scope17', 0x581b6b0: '4push17', 0x5a4c620: 'messages..Task',
    0x5a5cf00: 'UnboundedReceiver', 0x5a56e20: 'Counted', 0x63f0a50: '_Unwind_Resume',
    0x5a555c0: 'node..Inbox',
}
LOC = {
    0x64b8f70: ('node/src/consensus/server.rs', 193, 58),
    0x64b8f88: ('node/src/consensus/server.rs', 200, 34),
    0x64bb1e8: ('net_utils/src/channel.rs', 97, 47),
    0x64b9528: ('/src/sync/mpsc/unbounded.rs', 167, 47),
    0x64c6648: ('/src/task/coop/mod.rs', 397, 13),
}
STRINGS = {0x93b75a: b'consensus forward external tx', 0x93b777: b'forward_external_txs'}
EDGES = [
    JT, JT+16, JT+32, 0x64b8f70, 0x64e1360, 0x64b8f70, 0x64e1368,
    0x64bb1e8, 0x64e1360, 0x64bb1e8, 0x64e1368, 0x64b9528, 0x64e1360, 0x64b9528, 0x64e1368,
    TLS, 0x4e39140, 0x64e0510, TLS, 0x5819960, 0x64e0518, 0x5819960,
    0x93b75a, 0x58610b0, 0x64df480, 0x5a4bfb0, 0x93b777, 0x64b8f88, 0x4f12d00,
    0x581b6b0, 0x5a4c620, TLS, 0x5cdf410, 0x64e0510, 0x64c6648, 0x64e0520,
    0x5a5cf00, 0x64e6eb0, 0x64e72c0, 0x5a56e20, 0x64e02e8, 0x64df490, 0x63f0a50,
    0x64e6eb0, 0x64e72c0, 0x5a56e20, ARC, 0x64e0528, 0x64df4c0, 0x64df4a0,
    0x5a4bfb0, ARC, 0x5a555c0, 0x64e72c0, 0x5a56e20, 0x63f0a50, 0x64df4c0,
]


def jump_tables(im, obj, sec, table, linked, start, local):
    rel = obj.relocations(table)
    require(obj.section(table) == bytes(48) and sorted(rel) == list(range(0, 48, 4)), 'table shape')
    data = bytearray()
    for off in sorted(rel):
        entry = rel[off]
        target, add = obj.place(entry)
        require(entry[0] == 2 and target == sec and 0 <= add-off%16 < 1655, 'case')
        data += struct.pack('<i', POLL+add-JT-off)
        pos = linked._offset('.rodata', local+off)
        require(struct.unpack_from('<i', linked.data, pos)[0] == start+add-local-off, 'local case')
        print('case', hex(JT+off), hex(POLL+add-off%16))
    require(data == im.at(JT, 48), 'placed jump tables')
    print('placed tables', data.hex())


def helpers(node, im, funcs, linked, names):
    # One target slot serves both types. Verify each complete implementation.
    g['EDGES'][0x5a8e7c0] = [g['FREE'], g['FREE']]
    slow = [g['measure'](node, im, funcs, linked, {}, 0x5a8e7c0, names[off])[0]
            for off in (0x5c3, 0x639)]
    require(slow[0] == slow[1] and names[0x5c3] != names[0x639], 'release pair')
    for off, va, refs in [
        (0x1b1, 0x5819960, [0x64df4a0, 0x64b0d50, 0x64df830]),
        (0x3d4, 0x581b6b0, [0x64df480, 0x64df490, 0x64b68e0, 0x64df520, 0x57e1ec0, 0x63f0a50, 0x64df4c0]),
        (0x433, 0x5a4c620, [0x5b4db60, ARC, 0x5a4bfb0, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    ]:
        obj, sec, size = funcs[names[off]]
        data = bytearray(obj.section(sec))
        require(len(data) == size and not uw.differences(obj.frame(sec, 0), node.frame(va)), 'helper')
        for (k, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), refs, strict=True):
            require(kind in (2, 4, 9) and add == -4 and im.operand(va, k) == dest, 'helper field')
            struct.pack_into('<i', data, k, dest+add-va-k)
            print('helper field', hex(va), hex(k), kind, hex(dest), g['symbol'](obj, idx))
        require(data == im.body(va), 'placed helper')
        print('helper', hex(va), size, digest(obj.section(sec)), digest(data))
    for off, va in [(0x2d5, 0x58610b0), (0x32c, 0x5a4bfb0), (0x380, 0x4f12d00), (0x4fc, 0x5a8c530)]:
        obj, sec, size = funcs[names[off]]
        print('open helper', hex(va), size, digest(obj.section(sec)), len(im.body(va)), digest(im.body(va)))


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, g['RESUME'])
    require(im.at(TABLE, 32) == struct.pack('<4Q', 0, 152, 8, 0), 'target vtable')
    for key, dest in {TABLE: DROP, TABLE+24: POLL, **{k: v[0] for k, v in SLOTS.items()}}.items():
        require(node.slots[key] == hex(dest), 'RELATIVE')
        print('RELATIVE', hex(key), hex(dest))
    funcs = g['objects'](path/'probe')
    drop, name = g['vtable'](funcs, 152)
    linked = uw.Image((path/'probe/main').read_bytes())
    g['measure'](node, im, funcs, linked, {}, DROP, drop)
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(POLL)
    start = linked.symbols[name]
    actual = linked.body(start, size)
    frame = node.frame(POLL)
    require(len(raw) == len(target) == size == frame['range'] == 1655, 'extent')
    require(not uw.differences(obj.frame(sec, 0), frame) and
            not uw.differences(linked.frame(start), frame), 'unwind')
    print('object and linked unwind', digest(frame['cie']), frame['cfa'].hex(),
          frame['lsda'].hex(), frame['sites'])
    placed, fields, names, binding = bytearray(raw), [], {}, {}
    for (off, rel), dest in zip(sorted(obj.relocations(sec).items()), EDGES, strict=True):
        kind, idx, add = rel
        ref = names[off] = g['symbol'](obj, idx)
        want = 22 if dest == TLS else 9 if dest in SLOTS else 4 if dest in DIRECT else 2
        require(kind == want and raw[off:off+4] == bytes(4), 'field')
        require(add == {0x4a: 12, 0x6b: 28}.get(off, -4), 'addend')
        if dest != ARC:
            require(binding.setdefault(dest, ref) == ref, 'binding')
        row = dict(offset=off, width=4, kind=kind, addend=add)
        fields.append(row)
        print(hex(off), kind, add, hex(dest), ref)
        local = base['destination'](actual, start, off)
        if kind == 22:
            require('runtime7context7CONTEXT' in ref and off in (0x118, 0x157, 0x461), 'TLS')
            row['relaxation'] = 'gottpoff-ie-le'
            # Use the probe linker's IE -> LE instruction, and the observed node offset.
            placed[off-3:off] = actual[off-3:off]
            struct.pack_into('<i', placed, off, TLS)
            print('TLS', raw[off-3:off+4].hex(), actual[off-3:off+4].hex(), placed[off-3:off+4].hex())
            continue
        require(im.operand(POLL, off) == dest, 'operand')
        struct.pack_into('<i', placed, off, dest-POLL-off-4)
        if kind == 9:
            role = 'release_last' if off == 0x5c3 else SLOTS[dest][1]
            require(role in ref, role)
        elif kind == 4:
            require(DIRECT[dest] in ref, ref)
            if dest != g['RESUME']:
                require(local == linked.symbols[ref], 'linked call')
        elif dest in LOC:
            path_tail, line, col = LOC[dest]
            src, x, y = base['location'](node, dest)
            require(src.endswith(path_tail) and (x, y) == (line, col), 'target location')
            pos = linked._offset('.data.rel.ro', local)
            n, a, b = struct.unpack_from('<QII', linked.data, pos+8)
            if path_tail.startswith('/src/'):
                require((a, b) == (line, col), 'Tokio location')
            print('location', path_tail, line, col, 'probe length/line/col', n, a, b)
        elif dest in STRINGS:
            label = STRINGS[dest]
            pos = linked._offset('.rodata', local)
            require(linked.data[pos:pos+len(label)] == im.at(dest, len(label)) == label, 'label')
            print('label', label)
        elif JT <= dest < JT+48:
            table, val = obj.place(rel)
            require(val == dest-JT-4, 'table offset')
            if dest == JT:
                local_base = local
                jump_tables(im, obj, sec, table, linked, start, local)
            else:
                require(local == local_base+dest-JT, 'linked table')
        else:
            require('eager7destroy' in ref and local == linked.symbols[ref], 'TLS destructor')
    result = compare(raw, target, fields)
    require(placed == target and result['relocation_qualified'], 'placed poll')
    print(hex(POLL), digest(raw), digest(target), result)
    masked = {i for field in fields for i in range(field['offset'], field['offset']+4)}
    rewrites = {i for field in fields if field['kind'] == 22
                for i in range(field['offset']-3, field['offset'])}
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            passed = compare(raw, bad, fields)['relocation_qualified']
        except ValueError:
            passed = False
        require(passed == (i in masked), 'field vs opcode control')
        if passed:
            off, = [k for k in names if k <= i < k+4]
            dest = EDGES[list(names).index(off)]
            observed = (struct.unpack_from('<i', bad, off)[0] if dest == TLS
                        else base['destination'](bad, POLL, off))
            require(observed != dest, 'wrong destination')
    require(len(rewrites) == 9 and len(masked) == 228, 'mask accounting')
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, target, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('rejected', size, 'bit flips and both extent mutations')
    helpers(node, im, funcs, linked, names)
    other = g['objects'](path/'control')
    _, alt = g['vtable'](other, 152)
    o, s, length = other[alt]
    diff = uw.differences(o.frame(s, 0), frame)
    old = o.section(s)
    sites = [(x, y) for x, y in zip(frame['sites'], o.frame(s, 0)['sites'], strict=True) if x != y]
    require(length == size and diff == ['lsda'] and len(sites) == 2, 'control')
    require(old[:0x5b2] == raw[:0x5b2] and old[0x5d3:] == raw[0x5d3:] and old != raw, 'pad')
    print('without boxed disposal', length, digest(old), sum(x == y for x,y in zip(old, target)), sites)
    print('pads', raw[0x5b2:0x5d3].hex(), old[0x5b2:0x5d3].hex())
    return raw, dict(target_sha256=base['SHA'], records=[dict(
        start=POLL, end=POLL+size, source_offset=0, symbol=name, source_body_sha256=digest(raw),
        target_body_sha256=digest(target), comparison=result, relocations=fields,
        destinations=EDGES, sites=frame['sites'])])
def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == POLL and row['end'] == POLL+1655 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'drop record')
    window = dict(id=WINDOW_PREFIX+format(POLL, 'x'), component='consensus', target='node115',
                  label='External transaction forwarding worker poll', start=POLL, end=row['end'],
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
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
