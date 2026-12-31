"""RE-008 #3926. The consensus external transaction worker vtable and destructor."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(Path('research/work-items') / 'RE-008-i3926-heartbeat-pair-5a71d90/census.py'))
uw, require, digest, compare = (base[k] for k in ('uw', 'require', 'digest', 'compare'))
WINDOW_PREFIX = 'node115-re008-forward-drop-'
DROP, POLL, TABLE = 0x5a3ad30, 0x5a7dce0, 0x64b8f20
RX, TX, INBOX = 0x5a5cf00, 0x5a56e20, 0x5a555c0
COUNT, NET, CHAN, PLAIN = 0x64e6eb0, 0x64e72c0, 0x64e6f00, 0x64ebfa8
RESUME, PANIC, FREE = 0x63f0a50, 0x64df4c0, 0x64df4a0
SLOTS = {COUNT: 0x5a8c0f0, NET: 0x5a8c530, CHAN: 0x5a8d900, PLAIN: 0x5a8ee80,
         PANIC: 0x1680cab, FREE: 0x635de30, 0x64e01e8: 0x5ce57c0, 0x64e01f8: 0x5bb59d0}
EDGES = {
    DROP: [RX, COUNT, NET, RX, COUNT, NET, TX, COUNT, NET, TX, COUNT, NET, TX, RESUME, PANIC],
    INBOX: [RX, COUNT, COUNT, RESUME],
    TX: [0x581c500, CHAN, COUNT, CHAN, COUNT, RESUME, PANIC],
    RX: [0x64e01e8, 0x5aaba30, 0x5aaba30, PLAIN, 0x64e01f8, 0x5aaba30, PANIC, PLAIN, RESUME, PANIC],
    SLOTS[COUNT]: [FREE],
}
ROLES = {RX: 'UnboundedReceiver', TX: 'Counted$LT$messages..Task', RESUME: '_Unwind_Resume',
         PANIC: 'panic_in_cleanup', FREE: '_rjem_sdallocx', 0x581c500: '5close',
         0x64e01e8: 'notify_waiters', 0x64e01f8: 'lock_slow', 0x5aaba30: 'chan..Rx',
         **{k: '9drop_slow' for k in (COUNT, NET, CHAN, PLAIN)}}


def symbol(obj, index):
    at, _, section, offset, _ = obj.syms[index]
    require(offset == 0, 'symbol offset')
    return (obj.text(at) or obj.section_name(section)).removeprefix('.text.')


def objects(path):
    funcs = {}
    for file in sorted(path.glob('main.*.rcgu.o')):
        if not file.name.startswith(('main.node.', 'main.messages.')):
            continue
        obj = uw.Object(file.read_bytes())
        for names, sec, pos, n in obj.functions():
            for name in names:
                require(pos == 0, name)
                funcs[name] = None if name in funcs else (obj, sec, n)
    return funcs


def vtable(funcs, size):
    obj, sec, _ = funcs['forward']
    (idx, add), = [obj.place(r) for r in obj.relocations(sec).values() if r[0] == 2]
    raw = obj.section(idx)
    require(add == -4 and raw == struct.pack('<4Q', 0, size, 8, 0), 'future layout')
    fields = obj.relocations(idx)
    require(set(fields) == {0, 24}, 'future vtable fields')
    names = []
    for offset in (0, 24):
        kind, sym, add = fields[offset]
        require(kind == 1 and add == 0, 'absolute callback')
        names.append(symbol(obj, sym))
    require('drop_in_place$LT$node..forward..' in names[0] and 'node7forward28_' in names[1], names)
    print('vtable', raw.hex(), *names)
    return names


def measure(node, im, funcs, linked, bindings, va, name):
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(va)
    frame = node.frame(va)
    require(size == len(raw) == len(target) == frame['range'], name)
    require(not uw.differences(obj.frame(sec, 0), frame), 'object frame')
    require(not uw.differences(linked.frame(linked.symbols[name]), frame), 'linked frame')
    placed = bytearray(raw)
    fields, mask = [], {}
    for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), EDGES[va], strict=True):
        ref = symbol(obj, idx)
        require(kind == (9 if dest in SLOTS else 4) and add == -4, 'RELA')
        require(raw[off:off+4] == bytes(4) and ROLES[dest] in ref, ref)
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
                     destinations=EDGES[va], sites=frame['sites'])


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, RESUME)
    for slot, addr in {TABLE: DROP, TABLE+24: POLL, **SLOTS}.items():
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    require(im.at(TABLE, 32) == struct.pack('<4Q', 0, 152, 8, 0), 'target vtable')
    for slot, off, line, col in [(0x64b8f70, 0x8d, 193, 58), (0x64b8f88, 0x374, 200, 34)]:
        loc = base['location'](node, slot)
        require(loc == ('node/src/consensus/server.rs', line, col), loc)
        require(im.at(POLL+off-3, 2) == b'\x48\x8d' and im.operand(POLL, off) == slot, 'location use')
        print(hex(slot), loc)
    funcs = objects(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    drop, poll = vtable(funcs, 152)
    bindings = {}
    raw, row = measure(node, im, funcs, linked, bindings, DROP, drop)
    require(len(raw) == 284, 'extent')
    inbox, = [name for name in funcs if 'drop_in_place$LT$node..Inbox$GT$' in name]
    for va, name in [(INBOX, inbox), (TX, bindings[TX]), (RX, bindings[RX]), (SLOTS[COUNT], bindings[COUNT])]:
        measure(node, im, funcs, linked, bindings, va, name)
    require(len(set(bindings.values())) == len(bindings), 'helper symbol alias')
    for va, name in [(POLL, poll), (SLOTS[NET], bindings[NET])]:
        obj, sec, size = funcs[name]
        print('unmatched', hex(va), size, digest(obj.section(sec)), len(im.body(va)), digest(im.body(va)))
        require(len(im.body(va)) != size, 'revisit open mismatch')
    control = objects(path/'longer')
    bad, _ = vtable(control, 160)
    obj, sec, size = control[bad]
    require(sorted(obj.relocations(sec)) == [r['offset'] for r in row['relocations']], 'control fields')
    negative = compare(obj.section(sec), im.body(DROP), row['relocations'])
    require(size == 284 and not negative['relocation_qualified'], negative)
    print('longer inbox', digest(obj.section(sec)), negative['non_relocation_difference_offsets'])
    return raw, dict(target_sha256=base['SHA'], records=[row], slots={hex(k):hex(v) for k,v in SLOTS.items()})


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == DROP and row['end'] == DROP+284 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'drop record')
    window = dict(id=WINDOW_PREFIX+format(DROP, 'x'), component='consensus', target='node115',
                  label='External transaction forwarding future destructor', start=DROP, end=row['end'],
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
