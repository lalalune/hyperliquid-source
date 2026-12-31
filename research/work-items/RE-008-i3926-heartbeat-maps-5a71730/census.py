"""Two adjacent #115 consensus maps. Only the two callers are new windows."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-alt-action-serializers'))
from rebuild import Image, SHA, compare, digest, read_object, require
import unwind_compare_115 as uw

WINDOW_PREFIX = 'node115-re008-heartbeat-maps-'
ADV, HAS, RECORD = 0x5a71730, 0x5a719f0, 0x5a718e0
KEY, NUM, INSERT, MEM = 0x57f6cd0, 0x57f8890, 0x4dd1ce0, 0x64dfb50
CALLS = {
    ADV: [(102, MEM), (271, KEY), (399, INSERT)],
    HAS: [(142, NUM)],
    KEY: [(off, MEM) for off in (68, 232, 282, 408, 462)],
    NUM: [],
}


def functions(directory):
    result = {}
    for file in sorted(directory.glob('maps.maps*.rcgu.o')):
        for name, body, fields in read_object(file)[0]:
            result[name] = (body, fields, file) if name not in result else None
    return result


def memcmp_slot(image):
    sec = image.secs['.rela.dyn']
    dyn = list(image._symtab('.dynsym', '.dynstr'))
    data = image.data[sec['offset']:sec['offset'] + sec['size']]
    slot, = [at for at, info, add in struct.iter_unpack('<QQq', data)
             if info & 0xffffffff == 6 and add == 0 and dyn[info >> 32][0] == 'memcmp']
    return slot


def owner(im, node):
    require(im.ends[0x2e098e0] == 0x2e11140, 'owner FDE')
    loc = im.operand(0x2e0ab42, 3)
    size, line, col = struct.unpack('<QII', im.at(loc + 8, 16))
    path = im.at(int(node.slots[loc], 16), size)
    require((loc, path, line, col) == (0x6451b88, b'node/src/consensus/state.rs', 550, 17), 'location')
    for pc, slot, va in [(0x2e0b983, 0x64e8740, HAS), (0x2e0e261, 0x64e8750, RECORD),
                         (0x2e0e596, 0x64e8758, ADV)]:
        require(im.at(pc, 2) == b'\xff\x15' and im.operand(pc, 2) == slot and
                node.slots[slot] == hex(va), 'caller')
        print(path.decode(), line, col, hex(pc), im.at(pc, 6).hex(), hex(slot), hex(va))


def matched(va, names, funcs, local, node, im, mem):
    name = names[va]
    raw, fields, file = funcs[name]
    addr = local.symbols[name]
    target = im.body(va)
    linked = local.body(addr, len(raw))
    rels = [r for r, _ in fields]
    score = compare(raw, target, rels)
    require(score['relocation_qualified'] and compare(linked, target, rels)['relocation_qualified'], name)
    placed = bytearray(raw)
    mask = set()
    for (r, (category, symbol)), (off, dest) in zip(fields, CALLS[va], strict=True):
        kind = 9 if dest == MEM else 4
        require(r == dict(offset=off, width=4, kind=kind, addend=-4), r)
        require(category == 'symbol' and im.operand(va, off) == dest, (name, off))
        actual = addr + off + 4 + struct.unpack_from('<i', linked, off)[0]
        if dest == MEM:
            require(symbol == 'memcmp' and actual == mem, 'GLOB_DAT')
        else:
            label = '6insert17h' if dest == INSERT else '16binary_search_by17h'
            require(label in symbol and raw[off - 1] == 0xe8 and actual == local.symbols[symbol], symbol)
            require(names.setdefault(dest, symbol) == symbol, 'callee')
        struct.pack_into('<i', placed, off, dest - va - off - 4)
        mask.update(range(off, off + 4))
        print(hex(va), off, kind, hex(dest), symbol)
    require(placed == target, 'placement')
    for i in range(len(raw)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(compare(bad, target, rels)['relocation_qualified'] == (i in mask), i)
        if i in mask:
            off, dest = next((k, v) for k, v in CALLS[va] if k <= i < k + 4)
            require(va + off + 4 + struct.unpack_from('<i', bad, off)[0] != dest, i)
    try:
        compare(raw[:-1], target, rels)
    except ValueError:
        pass
    else:
        raise ValueError('truncation')
    obj = uw.Object(file.read_bytes())
    (section, offset, size), = [(s, p, z) for aliases, s, p, z in obj.functions() if name in aliases]
    frame = node.frame(va)
    require(size == len(raw) == frame['range'], 'STT_FUNC/FDE')
    for probe in (local.frame(addr), obj.frame(section, offset)):
        require(not uw.differences(probe, frame), (name, uw.differences(probe, frame)))
    print(hex(va), len(raw), 'raw equal', score['raw_equal_bytes'], 'outside fields', len(raw)-len(mask),
          'placement, frames, mutations and short control passed')
    return dict(start=va, end=im.ends[va], symbol=name, target_body_sha256=digest(target),
                source_body_sha256=digest(raw), comparison=score, relocations=rels,
                edges=CALLS[va], cie_sha256=digest(frame['cie']), cfa=frame['cfa'].hex())


def check(directory):
    print('RE-008 #3926 node115', SHA)
    node = uw.load_target()
    im = Image(node.data)
    owner(im, node)
    local = uw.Image((directory/'primary/maps').read_bytes())
    require(memcmp_slot(node) == MEM, 'target memcmp')
    mem = memcmp_slot(local)
    funcs = functions(directory/'primary')
    names = {ADV: 'advance', HAS: 'has', RECORD: 'record'}
    records, helpers, bodies = [], [], bytearray()
    for va in CALLS:
        row = matched(va, names, funcs, local, node, im, mem)
        if va in (HAS, ADV):
            row['source_offset'] = len(bodies)
            bodies.extend(funcs[names[va]][0])
            records.append(row)
        else:
            helpers.append(row)
    misses = {}
    for va in (INSERT, RECORD):
        raw, fields, _ = funcs[names[va]]
        target = im.body(va)
        require(len(raw) != len(target), 'reassess mismatch')
        misses[hex(va)] = dict(symbol=names[va], source_length=len(raw), target_length=len(target),
                               source_sha256=digest(raw), target_sha256=digest(target), fields=fields)
        print('unmatched', hex(va), len(raw), 'vs', len(target))
    wrong, fields, _ = functions(directory/'equal')['advance']
    negative = compare(wrong, im.body(ADV), [r for r, _ in fields])
    require(not negative['relocation_qualified'] and im.at(ADV + 334, 2) == bytes.fromhex('7347')
            and wrong[334:336] == bytes.fromhex('7604'), 'equality control')
    print('equal allowed control rejected', len(wrong), 'bytes, jae +71 vs jbe +4')
    return bodies, dict(target_sha256=SHA, records=records, helpers=helpers, unmatched=misses,
                        equal_control=dict(source_sha256=digest(wrong), comparison=negative))


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
            label={ADV: 'Heartbeat strictly increasing keyed update', HAS: 'Heartbeat u64 membership'}[va],
            start=va, end=row['end'], target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO map caller',
            source=dict(path=path, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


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
