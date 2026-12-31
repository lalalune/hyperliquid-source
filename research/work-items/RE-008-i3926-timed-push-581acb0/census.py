"""RE-008 #3926. Follow both server queue sends and compare the timed push."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-008-i3926-forward-push-581b6b0/census.py')
probe, base, uw, digest, require = (prior[k] for k in ('probe', 'base', 'uw', 'digest', 'require'))
WINDOW_PREFIX = 'node115-re008-timed-push-'
POLL, FRAME, PUSH = 0x5a7d380, 0x581b0c0, 0x581acb0
ARC, FREE, LOC = prior['ARC'], prior['FREE'], prior['LOC']
SLOTS = {**prior['SLOTS'], 0x64e0990: 0x1629690, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0}
PUSH_ROLE = 'list11Tx$LT$T$GT$4push17'


def routes(path):
    funcs = probe['objects'](path)
    obj, sec, length = funcs['dispatch']
    calls = []
    for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        name = probe['symbol'](obj, idx)
        if PUSH_ROLE in name:
            require((kind, add, obj.section(sec)[off-1]) == (4, -4, 0xe8), 'push call')
            calls.append((off, name))
    first, second = calls
    require(first[1] != second[1], 'aliased calls')
    print(path.name, 'dispatch', length, digest(obj.section(sec)), calls)
    return funcs, first, second


def source(node, im, funcs, linked, first, second):
    base['check_resume'](node, prior['RESUME'])
    for slot, dest in {**SLOTS, 0x64b8f00: 0x5a3abe0, 0x64b8f18: POLL}.items():
        require(node.slots[slot] == hex(dest), 'slot')
        print('RELATIVE', hex(slot), hex(dest))
    require(len(im.body(POLL)) == 2395 and im.operand(POLL, 0x430) == 0x64b8f58 and
            base['location'](node, 0x64b8f58) == ('node/src/consensus/server.rs', 172, 36), 'server')
    require(im.operand(0x5a7d760, 3) == 0x93b741 and
            im.at(0x93b741, 25) == b'tx_hash_to_seq_num insert', 'label')
    for va, dest in [(0x5a7d628, 0x64e0990), (0x5a7d7be, 0x4f1e2d0), (0x5a7d83b, FRAME),
                     (0x5a7d8c2, ARC), (0x5a7d8fb, 0x64e0f78), (0x5a7d957, 0x64e0aa0),
                     (0x5a7d9d7, PUSH), (0x5a7da59, ARC)]:
        op = b'\xff\x15' if dest in SLOTS else b'\xe8'
        require(im.at(va, len(op)) == op and im.operand(va, len(op)) == dest, 'poll edge')
        print('poll', hex(va), hex(dest))
    obj, sec, size = funcs['dispatch']
    addr = linked.symbols['dispatch']
    for off, symbol in (first, second):
        require(base['destination'](linked.body(addr, size), addr, off) == linked.symbols[symbol],
                'linked send')
    rel = obj.relocations(sec)
    for off, role in [(0x117, 'overflowing_add_signed'), (0x181, 'add_days')]:
        kind, idx, add = rel[off]
        require(first[0] < off < second[0] and (kind, add) == (9, -4) and
                role in probe['symbol'](obj, idx), 'chrono')
    delay = b'\xb9' + struct.pack('<I', 70_000_000)
    require(im.at(0x5a7d8f6, 5) == obj.section(sec)[0x110:0x115] == delay, '70 ms')
    data, add = obj.place(rel[0x1a2])
    require(im.operand(0x5a7d916, 3) == 0x4679d4 and add == -4, 'max time reference')
    maximum = im.at(0x5a7d91e, 4) + im.at(0x4679d4, 8)
    require(obj.section(data) == maximum, 'chrono max')
    print('delay', delay.hex(), 'max', maximum.hex(), 'stores', im.at(0x5a7d9b1, 23).hex())


def measure(node, im, funcs, linked, va, name):
    obj, sec, size = funcs[name]
    raw, target = obj.section(sec), im.body(va)
    frame = node.frame(va)
    start = linked.symbols[name]
    require(size == len(raw) == len(target) == frame['range'], 'FDE extent')
    require(not uw.differences(obj.frame(sec, 0), frame)
            and not uw.differences(linked.frame(start), frame), 'unwind')
    print('object and linked unwind', digest(frame['cie']), frame['cfa'].hex(),
          frame['lsda'].hex(), frame['sites'])
    edges = prior['EDGES'].copy()
    edges[4] = (ARC, '9drop_slow') if va == PUSH else (0x57e37e0, 'drop_in_place$LT$messages..Frame')
    placed, fields, mask = bytearray(raw), [], {}
    for (off, (kind, idx, add)), (dest, role) in zip(sorted(obj.relocations(sec).items()), edges, strict=True):
        symbol = probe['symbol'](obj, idx)
        require(kind == (9 if dest in SLOTS else 2 if dest == LOC else 4) and add == -4, 'RELA')
        require(role in symbol and raw[off:off+4] == bytes(4) and im.operand(va, off) == dest, role)
        local = base['destination'](linked.body(start, size), start, off)
        if dest in (LOC, 0x57e37e0):
            require(local == linked.symbols[symbol], 'linked reference')
        if dest == LOC:
            prior['block_location'](node, linked, local)
        if dest == ARC:
            probe['EDGES'][SLOTS[ARC]] = [FREE, FREE]
            probe['measure'](node, im, funcs, linked, {}, SLOTS[ARC], symbol)
        fields.append(dict(offset=off, width=4, kind=kind, addend=add))
        struct.pack_into('<i', placed, off, dest+add-va-off)
        mask.update({i: (off, dest) for i in range(off, off+4)})
        print(hex(off), kind, add, hex(dest), symbol)
    result = probe['compare'](raw, target, fields)
    require(placed == target and result['relocation_qualified'], 'placed code')
    print(hex(va), digest(raw), digest(target), result)
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        passed = probe['compare'](raw, bad, fields)['relocation_qualified']
        require(passed == (i in mask), 'mask control')
        if passed:
            off, dest = mask[i]
            require(base['destination'](bad, va, off) != dest, 'edge control')
    for bad in (raw[:-1], raw+b'\0'):
        try:
            probe['compare'](bad, target, fields)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('rejected', size, 'bit flips and both extent mutations')
    return raw, dict(start=va, end=va+size, source_offset=0, symbol=name, source_body_sha256=digest(raw),
                     target_body_sha256=digest(target), comparison=result, relocations=fields,
                     destinations=[dest for dest, _ in edges], sites=frame['sites'])


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    funcs, first, second = routes(path/'probe')
    linked = uw.Image((path/'probe/main').read_bytes())
    source(node, im, funcs, linked, first, second)
    measure(node, im, funcs, linked, FRAME, first[1])
    raw, row = measure(node, im, funcs, linked, PUSH, second[1])
    for variant, extent in [('default', 510), ('imported', 504), ('wide', 512)]:
        other, _, (_, name) = routes(path/variant)
        obj, sec, length = other[name]
        data = obj.section(sec)
        print(variant, length, digest(data), 'fields', len(obj.relocations(sec)))
        require(len(data) == length == extent and data != raw, 'control')
        if variant == 'default':
            changed = [i for i, (x, y) in enumerate(zip(data, raw, strict=True)) if x != y]
            require(len(changed) == 12 and min(changed) >= 0x182 and max(changed) < 0x18e, 'order')
            print('copy order', data[0x182:0x18e].hex(), raw[0x182:0x18e].hex())
    return raw, dict(target_sha256=base['SHA'], records=[row])
def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row, = records
    require(row['start'] == PUSH and row['end'] == PUSH+510 and row['source_body_sha256'] == bodies_sha
            and row['comparison']['relocation_qualified'], 'push record')
    window = dict(id=WINDOW_PREFIX+format(PUSH, 'x'), component='consensus', target='node115',
                  dependency='vendored-crates', label='Tokio list Tx::push for the 24-byte timed buffer',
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
