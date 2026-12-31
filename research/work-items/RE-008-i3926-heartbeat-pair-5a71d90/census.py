"""Static linked and object comparison of both heartbeat projections."""
import argparse
from io import BytesIO
from elftools.elf.elffile import ELFFile
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-010-alt-action-serializers'))
from rebuild import Image, NODE, SHA, compare, digest, read_object, require
import unwind_compare_115 as uw

WINDOW_PREFIX = 'node115-re008-heartbeat-pair-'
PRODUCE, BUILD, CONSUME = 0x5a71d90, 0x4d55b50, 0x4e3dfb0
SAMPLES, FAULTS, STEP, RESERVE = 0x5b80ea0, 0x5b72830, 0x5138730, 0x5963a10
HIT, CLASSIFY = 0x5a327a0, 0x5a30130
MALLOC, ERROR, FREE, RESUME = 0x64df480, 0x64df498, 0x64df4a0, 0x63f0a50
LOCATIONS = {0x64a3718: (534, 47), 0x64a2068: (161, 36)}
SLOTS = {MALLOC: 0x6355830, ERROR: 0x141e264, FREE: 0x635de30,
         0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0,
         0x64df830: 0x1680c10, 0x64e8718: PRODUCE}
LABELS = {BUILD: 'batch', CONSUME: 'consume', STEP: 'btree..map..Iter',
          HIT: 'project3hit17', CLASSIFY: 'status8classify', RESERVE: 'do_reserve_and_handle',
          MALLOC: '_rjem_malloc', FREE: '_rjem_sdallocx', ERROR: 'handle_error',
          RESUME: '_Unwind_Resume', 0x64df830: 'unwrap_failed', 0x5963650: 'finish_grow',
          0x64df580: '_rjem_rallocx', 0x64df588: '_rjem_realloc', 0x64df590: '_rjem_mallocx'}
EDGES = {
    PRODUCE: [(113, BUILD), (129, CONSUME)],
    SAMPLES: [(39, STEP), (74, HIT), (89, STEP), (156, MALLOC), (308, STEP),
              (331, HIT), (405, RESERVE), (515, ERROR), (546, FREE), (554, RESUME)],
    FAULTS: [(36, STEP), (74, CLASSIFY), (96, STEP), (238, MALLOC), (484, STEP),
             (503, CLASSIFY), (641, RESERVE), (718, ERROR), (754, FREE), (762, RESUME)],
    STEP: [(507, 0x64a3718), (513, 0x64df830), (522, 0x64a2068), (528, 0x64df830)],
    RESERVE: [(19, ERROR), (96, 0x5963650), (138, ERROR)],
    0x5963650: [(111, 0x64df580), (125, 0x64df588), (168, 0x64df590), (179, MALLOC)],
}


def destination(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


def location(image, slot):
    size, line, col = struct.unpack_from('<QII', image.data, image._offset('.data.rel.ro', slot)+8)
    pos = image._offset('.rodata', int(image.slots[slot], 16))
    return image.data[pos:pos+size].decode(), line, col


def check_resume(image, address):
    pos = image._offset('.plt', address)
    code = image.data[pos:pos+6]
    require(code[:2] == b'\xff\x25', 'PLT shape')
    slot = destination(code, address, 2)
    elf = ELFFile(BytesIO(image.data))
    rel = elf.get_section_by_name('.rela.plt')
    entry, = [r for r in rel.iter_relocations() if r['r_offset'] == slot]
    name = elf.get_section(rel['sh_link']).get_symbol(entry['r_info_sym']).name
    require(entry['r_info_type'] == 7 and name == '_Unwind_Resume', 'JUMP_SLOT')
    print('resume', hex(address), hex(slot), name)


def object_frames(path, rows, local):
    wanted = {row['symbol']: row for row in rows}
    for file in sorted(path.glob('query9.query9*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        for aliases, sec, pos, size in obj.functions():
            for name in set(aliases).intersection(wanted):
                row = wanted.pop(name)
                frame = obj.frame(sec, pos)
                body, fields = obj.body(sec, pos, size)
                require(digest(body) == row['source_body_sha256'], 'object function')
                require(fields == tuple((r['offset'], 4) for r in row['relocations']), 'object fields')
                require(not uw.differences(frame, local.frame(local.symbols[name])), 'link frame')
                row['object_unwind'] = row['linked_unwind']
                if frame['sites']:
                    bad = dict(frame, lsda=frame['lsda'][:-1])
                    require(uw.differences(bad, frame) == ['lsda'], 'short LSDA')
    require(not wanted, 'missing object')


def load(path):
    funcs = {}
    for file in sorted(path.glob('query9.query9*.rcgu.o')):
        for name, code, fields in read_object(file)[0]:
            funcs[name] = None if name in funcs else (code, fields)
    return funcs, uw.Image((path/'query9').read_bytes())


def evidence(va, name, funcs, local, node, im, names):
    raw, fields = funcs[name]
    target = im.body(va)
    addr = local.symbols[name]
    actual = local.body(addr, len(raw))
    rels = [r for r, _ in fields]
    score = compare(raw, target, rels)
    require(score['relocation_qualified'] and compare(actual, target, rels)['relocation_qualified'], name)
    placed = bytearray(raw)
    masked = set()
    for (r, ref), (off, dest) in zip(fields, EDGES[va], strict=True):
        kind = 2 if dest in LOCATIONS else 9 if dest in SLOTS else 4
        require(r == dict(offset=off, width=4, addend=-4, kind=kind), r)
        require(im.operand(va, off) == dest, hex(dest))
        linked = destination(actual, addr, off)
        if kind == 2:
            require(ref == ('data', None), ref)
            loc = location(node, dest)
            require(loc == location(local, linked) and loc[1:] == LOCATIONS[dest] and
                    loc[0].endswith('/collections/btree/navigate.rs'), loc)
            print(hex(dest), loc)
        else:
            key, sym = ref
            require(key == 'symbol' and LABELS[dest] in sym and names.setdefault(dest, sym) == sym, ref)
            if kind == 9:
                require(actual[off-2:off] == b'\xff\x15' and local.slots[linked] == sym, sym)
            elif dest == RESUME:
                check_resume(local, linked)
            else:
                require(actual[off-1] == 0xe8 and linked == local.symbols[sym], sym)
        print(hex(va), off, kind, hex(dest), 'local', hex(linked))
        masked.update(range(off, off+4))
        struct.pack_into('<i', placed, off, dest-va-off-4)
    require(placed == target, 'placement')
    for i in range(len(raw)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target and compare(bad, target, rels)['relocation_qualified'] == (i in masked), i)
    for off, dest in EDGES[va]:
        bad = bytearray(placed)
        struct.pack_into('<i', bad, off, (STEP if dest != STEP else HIT)-va-off-4)
        require(compare(bad, target, rels)['relocation_qualified'] and bad != target, off)
    try:
        compare(raw[:-1], target, rels)
    except ValueError:
        pass
    else:
        raise ValueError('short extent')
    expected, frame = node.frame(va), local.frame(addr)
    require(len(raw) == expected['range'] == frame['range'], 'FDE')
    state = uw.cause(frame, expected)
    if va == FAULTS:
        require(state == 'padding' and frame['cfa'] == expected['cfa'] + bytes(4), state)
    else:
        require(not uw.differences(frame, expected), state)
    print(hex(va), name, len(raw), score['raw_equal_bytes'], 'raw equal,',
          len(raw)-len(masked), 'outside fields, mutations and truncation rejected, unwind', state)
    return dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(raw),
                target_body_sha256=digest(target), comparison=score, relocations=rels,
                destinations=EDGES[va], linked_unwind=state, sites=frame['sites'])


def check(base):
    print('RE-008 #3926 node115', SHA)
    node = uw.load_target()
    im = Image(node.data)
    for slot, dest in SLOTS.items():
        require(node.slots[slot] == hex(dest), hex(slot))
    require(im.at(0x2e0a7f5, 2) == b'\xff\x15' and im.operand(0x2e0a7f5, 2) == 0x64e8718, 'owner')
    require(im.at(0x4d55b90, 1) == b'\xe8' and im.operand(0x4d55b90, 1) == SAMPLES, 'builder')
    require(im.at(RESUME, 2) == b'\xff\x25' and im.operand(RESUME, 2) == 0x64ee178, 'resume PLT')
    check_resume(node, RESUME)
    funcs, local = load(base/'primary')
    offset, (_, samples) = funcs['batch'][1][0]
    require('spec_from_iter' in samples and offset['kind'] == 4, 'batch collector')
    pos = local.symbols['batch']
    require(destination(local.body(pos, len(funcs['batch'][0])), pos, offset['offset'])
            == local.symbols[samples], 'batch link')
    faults, = [n for n, f in funcs.items() if f and 'spec_from_iter' in n
               and any('status8classify' in str(ref) for _, ref in f[1])]
    names = {PRODUCE: 'producer', SAMPLES: samples, FAULTS: faults}
    records, reused, bodies = [], [], bytearray()
    for va in EDGES:
        name = names[va]
        row = evidence(va, name, funcs, local, node, im, names)
        if va in (PRODUCE, SAMPLES):
            row['source_offset'] = len(bodies)
            bodies.extend(funcs[name][0])
            records.append(row)
        else:
            reused.append(row)
    object_frames(base/'primary', records + reused, local)
    sizes = {}
    for va in (BUILD, CONSUME, HIT, CLASSIFY):
        sizes[hex(va)] = (len(funcs[names[va]][0]), len(im.body(va)))
        print('other callee', hex(va), sizes[hex(va)])
    other, _ = load(base/'control')
    step, = [f for n, f in other.items() if LABELS[STEP] in n and f]
    require(len(step[0]) == 502, 'iterator control')
    print('16-unit iterator', len(step[0]), 'vs', len(im.body(STEP)))
    return bodies, dict(target_sha256=SHA, records=records, reused=reused, other_sizes=sizes,
                        symbols={hex(k): v for k, v in names.items()}, control_sha256=digest(step[0]))


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), component='consensus',
            dependency='rust-alloc' if va == SAMPLES else None, target='node115',
            label=('Heartbeat ratio producer' if va == PRODUCE else 'Vec::from_iter of heartbeat ratios'),
            start=va, end=row['end'], target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 '+('producer' if va == PRODUCE else 'alloc Vec collector'),
            source=dict(path=path, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.base)
    for file, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(file, digest(data))
        if args.record:
            (HERE/file).write_bytes(data)
        else:
            require((HERE/file).read_bytes() == data, file)
