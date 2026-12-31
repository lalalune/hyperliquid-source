"""RE-008 #3926. The 32-byte input dropped by the paired worker."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "worker", "research/work-items/RE-008-i3926-links-drop-5a3abe0/census.py")
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
probe, base, uw = worker.probe, worker.base, worker.uw
require, digest = probe.require, probe.digest
DROP, COUNT, FREE, PANIC = worker.INPUT, probe.COUNT, probe.FREE, probe.PANIC
POP, DRAIN, CHANNEL = 0x5819f10, 0x5aab990, 0x64e6ef8
NOTIFY, LOCK, ABORT = 0x64e01e8, 0x64e01f8, 0x64e02e8
LOCATION, UNWRAP = 0x64b0d50, 0x64df830
WINDOW_PREFIX = 'node115-re008-input-drop-'
probe.SLOTS.update({CHANNEL: 0x5a8d2f0, COUNT: 0x5a8c0f0, FREE: 0x635de30,
                    NOTIFY: 0x5ce57c0, LOCK: 0x5bb59d0, ABORT: 0x5c9b050, UNWRAP: 0x1680c10})
probe.EDGES.update({
    DROP: [NOTIFY, POP, FREE, POP, POP, FREE, POP, CHANNEL, COUNT, ABORT,
           LOCK, DRAIN, CHANNEL, COUNT, probe.RESUME, PANIC, PANIC],
    probe.SLOTS[CHANNEL]: [FREE, POP, FREE, FREE, probe.RESUME, PANIC],
    DRAIN: [POP, FREE, POP, ABORT], probe.SLOTS[COUNT]: [FREE],
})
probe.ROLES.update({NOTIFY: 'notify_waiters', POP: '3pop17', FREE: '_rjem_sdallocx',
                    CHANNEL: '9drop_slow', COUNT: '9drop_slow', ABORT: '5abort',
                    LOCK: 'lock_slow', DRAIN: '5drain17'})


def pop(node, im, funcs, linked, bindings):
    # Already counted in the dependency shard. Verify the concrete instance
    # selected by both the destructor and its unwind guard in this build.
    name = bindings[POP]
    obj, sec, n = funcs[name]
    raw = obj.section(sec)
    target = im.body(POP)
    require(n == len(raw) == len(target) == 492, 'pop bounds')
    va = linked.symbols[name]
    frame = node.frame(POP)
    require(not uw.differences(obj.frame(sec, 0), frame)
            and not uw.differences(linked.frame(va), frame), 'pop unwind')
    fields = []
    placed = bytearray(raw)
    for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()),
                                             [FREE, LOCATION, UNWRAP], strict=True):
        require(kind == (2 if dest == LOCATION else 9) and add == -4, 'pop reloc')
        require(im.operand(POP, off) == dest and raw[off:off+4] == bytes(4), 'pop operand')
        if dest == LOCATION:
            local = base['destination'](linked.body(va, n), va, off)
            for image, address in ((node, dest), (linked, local)):
                pointer = image.slots[address]
                pos = image.symbols[pointer] if pointer in image.symbols else int(pointer, 16)
                pos = image._offset('.rodata', pos)
                size, line, column = struct.unpack_from('<QII', image.data,
                                                        image._offset('.data.rel.ro', address)+8)
                path = image.data[pos:pos+size].decode()
                require(path.endswith('/src/sync/mpsc/list.rs') and (line, column) == (416, 45),
                        'list location')
                print('pop location', path.split('/')[-1], line, column, len(path))
        else:
            symbol = probe.symbol(obj, idx)
            require(symbol == bindings[FREE] if dest == FREE else 'unwrap_failed' in symbol, symbol)
        print('pop edge', hex(off), kind, hex(dest))
        fields.append(dict(offset=off, width=4, kind=kind, addend=add))
        struct.pack_into('<i', placed, off, dest+add-POP-off)
    require(placed == target, 'pop placement')
    print('pop', digest(raw), digest(target), probe.compare(raw, target, fields))


def diagnostics(path):
    counts = Counter()
    for line in (path/'probe/import.log').read_text().splitlines():
        match = re.fullmatch(r'Error importing module: Failed to import function (\w+) due to None', line)
        require(match is not None, 'unexpected compiler diagnostic')
        counts[match[1]] += 1
    print('unavailable imports', sorted(counts.items()))
    require(not (path/'limited/import.log').read_bytes(), 'control diagnostics')


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    base['check_resume'](node, probe.RESUME)
    for slot, addr in {worker.TABLE: worker.DROP, worker.TABLE+24: worker.POLL, **probe.SLOTS}.items():
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    for call, dest in [(0x5a7dace, DROP), (0x5a7d558, POP), (0x5a7d5a3, POP)]:
        require(worker.POLL <= call < im.ends[worker.POLL] and im.at(call, 1) == b'\xe8'
                and im.operand(call, 1) == dest, 'worker call')
        print('poll', hex(call), hex(dest))
    require(im.operand(worker.POLL, 0xa0) == 0x64b8f40 and base['location'](node, 0x64b8f40)
            == ('node/src/consensus/server.rs', 167, 55), 'owner')
    funcs = probe.objects(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    outer, _ = probe.vtable(funcs, 264)
    bindings = {}
    probe.measure(node, im, funcs, linked, bindings, worker.DROP, outer)
    raw, row = probe.measure(node, im, funcs, linked, bindings, DROP, bindings[DROP])
    probe.measure(node, im, funcs, linked, bindings, DRAIN, bindings[DRAIN])
    probe.measure(node, im, funcs, linked, bindings, probe.SLOTS[COUNT], bindings[COUNT])
    probe.measure(node, im, funcs, linked, bindings, probe.SLOTS[CHANNEL], bindings[CHANNEL])
    require(len(set(bindings.values())) == len(bindings), 'symbol alias')
    pop(node, im, funcs, linked, bindings)
    diagnostics(path)
    auto = probe.objects(path/'automatic')
    obj, sec, n = auto[bindings[CHANNEL]]
    print('automatic inlining channel slow path', n, digest(obj.section(sec)), len(im.body(probe.SLOTS[CHANNEL])))
    require(n == 330 and len(im.body(probe.SLOTS[CHANNEL])) == 296, 'review helper')
    control = probe.objects(path/'limited')
    obj, sec, n = control[bindings[DROP]]
    print('limited imports', n, digest(obj.section(sec)))
    require(n == len(obj.section(sec)) == 656, 'limited control')
    return raw, dict(target_sha256=base['SHA'], records=[row], slots={hex(k):hex(v) for k,v in probe.SLOTS.items()})


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == DROP and row['end'] == DROP+616 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'drop record')
    window = dict(id=WINDOW_PREFIX+format(DROP, 'x'), component='consensus', target='node115',
                  label='Paired channel worker counted input destructor', start=DROP, end=row['end'],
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
