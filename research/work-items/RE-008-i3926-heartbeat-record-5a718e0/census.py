"""Static verification of the writer at 0x5a718e0, including the outlined step control."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-010-alt-action-serializers')
from rebuild import Image, SHA, compare, digest, read_object, require
import unwind_compare_115 as uw

WINDOW_PREFIX = 'node115-re008-heartbeat-record-'
VA = 0x5a718e0
EDGES = [
    (35, 0x64e0990, 0x1629690, '3Utc3now'),
    (83, 0x4dd3310, None, '6insert17h'),
    (141, 0x64df4a0, 0x635de30, '_rjem_sdallocx'),
    (247, 0x51df460, None, '10dying_next17h'),
]


def functions(path):
    return {name: (code, fields, file) for file in path.glob('record.record*.rcgu.o')
            for name, code, fields in read_object(file)[0]}


def check(path):
    node = uw.load_target()
    im = Image(node.data)
    print('RE-008 #3926 node115', SHA)
    require(im.ends[0x2e098e0] == 0x2e11140 and im.at(0x2e0e261, 2) == b'\xff\x15'
            and im.operand(0x2e0e261, 2) == 0x64e8750 and node.slots[0x64e8750] == hex(VA), 'caller')
    primary = path/'primary'
    obj = functions(primary)
    raw, fields, file = obj['record']
    local = uw.Image((primary/'record').read_bytes())
    address = local.symbols['record']
    target = im.body(VA)
    linked = local.body(address, len(raw))
    rels = [r for r, _ in fields]
    score = compare(raw, target, rels)
    require(score['relocation_qualified'] and compare(linked, target, rels)['relocation_qualified'], 'writer')
    placed = bytearray(raw)
    gaps = []
    masked = set()
    for (rel, (kind, sym)), (off, dest, slot_value, label) in zip(fields, EDGES, strict=True):
        require(rel == dict(offset=off, width=4, addend=-4, kind=9 if slot_value else 4), rel)
        require(kind == 'symbol' and label in sym and im.operand(VA, off) == dest, sym)
        actual = address + off + 4 + struct.unpack_from('<i', linked, off)[0]
        if slot_value:
            require(local.slots[actual] == sym and node.slots[dest] == hex(slot_value), 'GOT')
        else:
            require(actual == local.symbols[sym] and raw[off-1] == 0xe8, 'direct')
        struct.pack_into('<i', placed, off, dest - VA - off - 4)
        masked.update(range(off, off+4))
        va = slot_value or dest
        size = local.frame(local.symbols[sym])['range']
        expected = im.body(va)
        gap = dict(symbol=sym, va=va, source_length=size, target_length=len(expected),
                   target_body_sha256=digest(expected))
        print(off, hex(dest), hex(va), sym, 'callee lengths', size, len(expected))
        if size == len(expected):
            body, more, _ = obj[sym]
            result = compare(body, expected, [r for r, _ in more])
            require(va == 0x51df460 and not result['relocation_qualified'], 'step control')
            gap.update(source_body_sha256=digest(body), comparison=result, fields=more)
            print('step mismatch, unmasked equal', result['equal_non_relocation_bytes'],
                  'of', result['non_relocation_bytes'])
        gaps.append(gap)
    require(placed == target, 'placed')
    for i in range(len(raw)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(compare(bad, target, rels)['relocation_qualified'] == (i in masked), i)
        if i in masked:
            off, dest = next((k, v) for k, v, _, _ in EDGES if k <= i < k+4)
            require(VA + off + 4 + struct.unpack_from('<i', bad, off)[0] != dest, i)
    try:
        compare(raw[:-1], target, rels)
    except ValueError:
        pass
    else:
        raise ValueError('short body')
    unit = uw.Object(file.read_bytes())
    (sec, pos, size), = [(s, p, z) for aliases, s, p, z in unit.functions() if 'record' in aliases]
    frame = node.frame(VA)
    require(size == frame['range'] == len(raw) == 271, 'extent')
    for rebuilt in (unit.frame(sec, pos), local.frame(address)):
        require(not uw.differences(rebuilt, frame), 'unwind')
    solo, _, _ = functions(path/'solo')['record']
    require(len(solo) == 155, 'isolated writer')
    print(hex(VA), 'raw', score['raw_equal_bytes'], 'of', len(raw), 'outside fields',
          score['equal_non_relocation_bytes'], 'placed, unwind, truncation and mutations passed')
    print('without second consumer', len(solo), digest(solo))
    row = dict(start=VA, end=im.ends[VA], target_body_sha256=digest(target), source_offset=0,
               source_body_sha256=digest(raw), relocations=rels, comparison=score,
               cie_sha256=digest(frame['cie']), cfa=frame['cfa'].hex(), edges=EDGES)
    return raw, dict(target_sha256=SHA, records=[row], gaps=gaps, solo_sha256=digest(solo))


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = packet + '/bodies.bin', packet + '/census.json'
    row, = records
    window = dict(id=WINDOW_PREFIX+'5a718e0', component='consensus', target='node115',
                  label='Heartbeat u64 map writer and replaced row drop',
                  start=VA, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 ThinLTO map writer',
                  source=dict(path=body, encoding='binary', offset=0,
                              body_sha256=row['source_body_sha256']),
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
