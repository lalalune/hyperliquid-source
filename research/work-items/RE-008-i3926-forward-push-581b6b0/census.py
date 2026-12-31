"""RE-008 #3926. Follow the forwarding worker to its Tokio list sender."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
probe = runpy.run_path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
base, uw, digest, require = (probe[k] for k in ('base', 'uw', 'digest', 'require'))
WINDOW_PREFIX = 'node115-re008-forward-push-'
POLL, PUSH, POP = 0x5a7dce0, 0x581b6b0, 0x5819960
TASK, CLEANUP, RESUME = 0x5a4c620, 0x57e1ec0, 0x63f0a50
MALLOC, ERROR, OVERFLOW, PANIC = 0x64df480, 0x64df490, 0x64df520, 0x64df4c0
SLOTS = {MALLOC: 0x6355830, ERROR: 0x141e251, OVERFLOW: 0x1681da0, PANIC: 0x1680cab}
LOC, FREE, ARC = 0x64b68e0, 0x64df4a0, 0x64e4cb8
SLOTS.update({FREE: 0x635de30, ARC: 0x5a8e7c0})
EDGES = [(MALLOC, '_rjem_malloc'), (ERROR, 'handle_alloc_error'), (LOC, 'anon.'),
         (OVERFLOW, 'panic_const_add_overflow'), (CLEANUP, 'drop_in_place$LT$messages..Task$GT$'),
         (RESUME, '_Unwind_Resume'), (PANIC, 'panic_in_cleanup')]


def callback(path, control=False):
    funcs = probe['objects'](path)
    _, poll = probe['vtable'](funcs, 152)
    obj, sec, n = funcs[poll]
    linked = uw.Image((path/'main').read_bytes())
    start = linked.symbols[poll]
    raw = obj.section(sec)
    hits = []
    for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        name = probe['symbol'](obj, idx)
        if 'list11Tx$LT$T$GT$4push17' in name:
            require(kind == 4 and add == -4 and raw[off-1] == 0xe8, 'push call')
            require(base['destination'](linked.body(start, n), start, off) == linked.symbols[name],
                    'linked poll target')
            hits.append((off, name))
    (off, name), = hits
    require((n, off) == ((1641, 0x3ac) if control else (1663, 0x3c2)), 'poll variant')
    print('unmatched poll', n, digest(raw), 'push operand', hex(off), name)
    return funcs, linked, name


def block_location(node, linked, address):
    for image, slot in ((node, LOC), (linked, address)):
        size, line, col = struct.unpack_from('<QII', image.data, image._offset('.data.rel.ro', slot)+8)
        ptr = image.slots[slot]
        va = image.symbols[ptr] if ptr in image.symbols else int(ptr, 16)
        pos = image._offset('.rodata', va)
        path = image.data[pos:pos+size].decode()
        require(path.endswith('/src/sync/mpsc/block.rs') and (line, col) == (361, 36), 'block location')
        print('block.rs', line, col, 'path length', size)


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, RESUME)
    for slot, addr in {**SLOTS, 0x64b8f20: 0x5a3ad30, 0x64b8f38: POLL}.items():
        require(node.slots[slot] == hex(addr), 'slot')
        print('RELATIVE', hex(slot), hex(addr))
    require(im.operand(POLL, 0x374) == 0x64b8f88 and base['location'](node, 0x64b8f88)
            == ('node/src/consensus/server.rs', 200, 34), 'worker source')
    for off, dest in [(0x1b1, POP), (0x1ec, POP), (0x3d4, PUSH), (0x433, TASK)]:
        require(off+4 <= len(im.body(POLL)) and im.at(POLL+off-1, 1) == b'\xe8'
                and im.operand(POLL, off) == dest, 'poll path')
        print('poll call', hex(POLL+off-1), hex(dest))
    default, _, plain = callback(path/'probe')
    before, old, _ = default[plain]
    old_name = probe['symbol'](before, before.relocations(old)[0x1f3][1])
    owner, section, extent = default[old_name]
    print('automatic inlining cleanup', extent, digest(owner.section(section)))
    require(extent == 556, 'revisit inlining')
    funcs, linked, name = callback(path/'outline')
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(PUSH)
    require(raw == before.section(old), 'push changed with inlining')
    frame = node.frame(PUSH)
    start = linked.symbols[name]
    require(len(raw) == size == len(target) == frame['range'] == 517, 'extent')
    require(not uw.differences(obj.frame(sec, 0), frame)
            and not uw.differences(linked.frame(start), frame), 'unwind')
    print('object and linked unwind', digest(frame['cie']), frame['cfa'].hex(),
          frame['lsda'].hex(), frame['sites'])
    placed, fields, mask = bytearray(raw), [], {}
    for (off, (kind, idx, add)), (dest, role) in zip(sorted(obj.relocations(sec).items()), EDGES, strict=True):
        symbol = probe['symbol'](obj, idx)
        require(kind == (9 if dest in SLOTS else 2 if dest == LOC else 4) and add == -4, 'RELA')
        require(role in symbol and raw[off:off+4] == bytes(4) and im.operand(PUSH, off) == dest, role)
        local = base['destination'](linked.body(start, size), start, off)
        if dest == LOC:
            require(local == linked.symbols[symbol], 'linked Location')
            block_location(node, linked, local)
        if dest == CLEANUP:
            require(local == linked.symbols[symbol], 'linked cleanup')
            # Already registered at the distinct unwind destination.
            probe['SLOTS'].update(SLOTS)
            probe['EDGES'][CLEANUP] = [0x5b4db60, ARC, 0x57e22a0, FREE, FREE, RESUME]
            probe['ROLES'].update({0x5b4db60: 'alloc..vec..Vec', ARC: '9drop_slow',
                                   0x57e22a0: 'drop_in_place$LT$messages..Message$GT$'})
            bindings = {}
            probe['measure'](node, im, funcs, linked, bindings, CLEANUP, symbol)
            require(linked.symbols[bindings[0x57e22a0]] ==
                    base['destination'](linked.body(local, 188), local, 0x73), 'message drop')
        fields.append(dict(offset=off, width=4, kind=kind, addend=add))
        struct.pack_into('<i', placed, off, dest+add-PUSH-off)
        mask.update({i: (off, dest) for i in range(off, off+4)})
        print(hex(off), kind, add, hex(dest), symbol)
    result = probe['compare'](raw, target, fields)
    require(placed == target and result['relocation_qualified'], 'placed code')
    print(hex(PUSH), digest(raw), digest(target), result)
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        passed = probe['compare'](raw, bad, fields)['relocation_qualified']
        require(passed == (i in mask), 'mask control')
        if passed:
            off, dest = mask[i]
            require(base['destination'](bad, PUSH, off) != dest, 'edge control')
    for bad in (raw[:-1], raw+b'\0'):
        try:
            probe['compare'](bad, target, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('rejected', size, 'bit flips and both extent mutations')
    control, _, wide = callback(path/'wide', True)
    other, section, length = control[wide]
    require(length == len(other.section(section)) == 533, 'wide control')
    print('wide task', length, digest(other.section(section)))
    return raw, dict(target_sha256=base['SHA'], records=[dict(
        start=PUSH, end=PUSH+size, source_offset=0, symbol=name, source_body_sha256=digest(raw),
        target_body_sha256=digest(target), comparison=result, relocations=fields,
        destinations=[dest for dest, _ in EDGES], sites=frame['sites'])])


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == PUSH and row['end'] == PUSH+517 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'push record')
    window = dict(id=WINDOW_PREFIX+format(PUSH, 'x'), component='consensus', target='node115',
                  dependency='vendored-crates', label='Tokio list Tx::push for the 64-byte forwarding task',
                  start=PUSH, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  source_kind='Tokio 1.53.1 with Rust 1.95.0 ThinLTO',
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
