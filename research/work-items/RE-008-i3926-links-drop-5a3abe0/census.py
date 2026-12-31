"""RE-008 #3926. Compare the vtable destructor of the server's paired channel worker."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
shared = Path('research/work-items/RE-008-i3926-forward-drop-5a3ad30/census.py')
spec = importlib.util.spec_from_file_location("forward_drop", shared)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
base, uw, require, digest = probe.base, probe.uw, probe.require, probe.digest
DROP, POLL, TABLE = 0x5a3abe0, 0x5a7d380, 0x64b8f00
INPUT, NET, FRAMES = 0x5a55820, 0x64e72c8, 0x5a3aaf0
NUMBERED, PLAIN, PAIR = 0x5a3bd90, 0x5a55620, 0x5a55ca0
RESUME, PANIC = probe.RESUME, probe.PANIC
WINDOW_PREFIX = 'node115-re008-links-drop-'
probe.SLOTS = {NET: 0x5a8f2e0, PANIC: 0x1680cab}
probe.EDGES = {
    DROP: [INPUT, NET, FRAMES, NUMBERED] * 2 + [PLAIN, PLAIN, PANIC, PLAIN, PANIC]
          + [NET, FRAMES, PAIR] * 2 + [RESUME, PANIC],
    PAIR: [NUMBERED, PLAIN, PLAIN, RESUME, PANIC],
}
probe.ROLES = {
    INPUT: 'node..Input', NET: '9drop_slow', FRAMES: 'Pair$LT$messages..Frame',
    NUMBERED: 'Output$LT$messages..Numbered', PLAIN: 'Output$LT$alloc..sync..Arc',
    PAIR: 'Pair$LT$alloc..sync..Arc', RESUME: '_Unwind_Resume', PANIC: 'panic_in_cleanup',
}


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, RESUME)
    for slot, addr in {TABLE: DROP, TABLE+24: POLL, **probe.SLOTS}.items():
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    require(im.at(TABLE, 32) == struct.pack('<4Q', 0, 264, 8, 0), 'target vtable')
    for slot, off, line, col in [(0x64b8f40, 0xa0, 167, 55), (0x64b8f58, 0x430, 172, 36)]:
        loc = base['location'](node, slot)
        require(loc == ('node/src/consensus/server.rs', line, col), loc)
        require(im.at(POLL+off-3, 2) == b'\x48\x8d' and im.operand(POLL, off) == slot, 'location use')
        print(hex(slot), loc)
    # The worker poll must also refer to the same helpers in the same order.
    for call, dest in [(0x5a7dace, INPUT), (0x5a7dae1, NET), (0x5a7daeb, FRAMES),
                       (0x5a7daf4, NUMBERED), (0x5a7db00, PLAIN), (0x5a7dbfa, NET),
                       (0x5a7dc0a, FRAMES), (0x5a7dc13, PAIR)]:
        opcode = bytes.fromhex('ff15' if dest == NET else 'e8')
        require(POLL <= call < im.ends[POLL] and im.at(call, len(opcode)) == opcode
                and im.operand(call, len(opcode)) == dest, 'poll cleanup edge')
        print('poll cleanup', hex(call), hex(dest))
    funcs = probe.objects(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    drop, poll = probe.vtable(funcs, 264)
    bindings = {}
    raw, row = probe.measure(node, im, funcs, linked, bindings, DROP, drop)
    require(len(raw) == 329, 'extent')
    probe.measure(node, im, funcs, linked, bindings, PAIR, bindings[PAIR])
    require(len(set(bindings.values())) == len(bindings), 'helper symbol alias')
    for va, name in [(POLL, poll), (probe.SLOTS[NET], bindings[NET]),
                     *((k, bindings[k]) for k in (INPUT, FRAMES, NUMBERED, PLAIN))]:
        obj, sec, size = funcs[name]
        print('unmatched', hex(va), size, digest(obj.section(sec)), len(im.body(va)), digest(im.body(va)))
        require(len(im.body(va)) != size, 'revisit open mismatch')
    control = probe.objects(path/'longer')
    bad, _ = probe.vtable(control, 272)
    obj, sec, size = control[bad]
    print('longer input', size, digest(obj.section(sec)))
    require(size == len(obj.section(sec)) == 335, 'input layout control')
    return raw, dict(target_sha256=base['SHA'], records=[row], slots={hex(k):hex(v) for k,v in probe.SLOTS.items()})


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == DROP and row['end'] == DROP+329 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'drop record')
    window = dict(id=WINDOW_PREFIX+format(DROP, 'x'), component='consensus', target='node115',
                  label='Paired channel worker future destructor', start=DROP, end=row['end'],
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
