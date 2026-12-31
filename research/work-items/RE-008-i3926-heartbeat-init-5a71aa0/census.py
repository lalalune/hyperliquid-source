"""Rebuild evidence for the complete #115 heartbeat initializer."""
import argparse
import json
import runpy
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE / 'check.py'))
base = prior['base']
uw, require, digest = (prior[k] for k in ('uw', 'require', 'digest'))
destination, location, VA = (prior[k] for k in ('destination', 'location', 'VA'))
WINDOW_PREFIX = 'node115-re008-heartbeat-init-'
# Offset, ELF relocation type, target VA, callee (None for the Location).
EDGES = [(30, 9, 0x64e0990, 0x1629690),
         (276, 4, 0x4dda030, 0x4dda030),
         (738, 2, 0x64a3718, None),
         (744, 9, 0x64df830, 0x1680c10)]


def extract(path):
    (result,) = [(f, b, r) for f in path.glob('row.row*.rcgu.o')
                 for name, b, r in base['read_object'](f)[0] if name == 'populate']
    return result


def check(path):
    print('RE-008 #3926 node115', base['SHA'])
    node = uw.load_target()
    im = base['Image'](node.data)
    target = prior['inputs'](im, node)
    owner = 0x2e157c0
    require(im.ends[owner] == 0x2e197f5, 'second caller FDE')
    ins = prior['decode'](im.body(owner))
    loc = im.operand(0x2e179b0, 3)
    require(loc == 0x6451bb8 and location(node, loc) ==
            ('node/src/consensus/mempool.rs', 516, 38), 'second caller Location')
    require(ins[0x2e17f18-owner] == 'lea rdi, [rax + 0x538]' and
            ins[0x2e17f1f-owner] == 'lea rsi, [rsp + 0x3e0]' and
            ins[0x2e17f27-owner].startswith('call qword ptr [rip') and
            im.operand(0x2e17f27, 2) == 0x64e87c0, 'second caller')
    print('caller', hex(loc), location(node, loc), '0x2e17f18', im.at(0x2e17f18, 21).hex())
    file, raw, fields = extract(path / 'matched')
    obj = uw.Object(file.read_bytes())
    (extent,) = [(s, p, n) for names, s, p, n in obj.functions() if 'populate' in names]
    sec, start, n = extent
    local = uw.Image((path / 'matched/row').read_bytes())
    addr = local.symbols['populate']
    linked = local.body(addr, n)
    frame = node.frame(VA)
    require(n == frame['range'] == len(raw) == len(target) == 752, 'extent')
    for other in (obj.frame(sec, start), local.frame(addr)):
        require(not uw.differences(frame, other), 'unwind')
    print('object/link/target frames', n, digest(frame['cie']), frame['cfa'].hex(),
          frame['lsda'].hex(), frame['sites'])
    rels = [r for r, _ in fields]
    score = base['compare'](raw, target, rels)
    require(score['relocation_qualified'] and score['raw_equal_bytes'] == 739, score)
    require(base['compare'](linked, target, rels)['relocation_qualified'], 'linked')
    print('object', digest(raw), 'target', digest(target), score)
    placed = bytearray(raw)
    mask, helpers = {}, []
    for (rel, ref), (off, kind, dest, callee) in zip(fields, EDGES, strict=True):
        require(rel == dict(offset=off, width=4, kind=kind, addend=-4), rel)
        require(destination(target, VA, off) == dest and raw[off:off+4] == bytes(4), off)
        actual = destination(linked, addr, off)
        if kind == 2:
            loc = location(local, actual)
            require(loc == location(node, dest) and loc[0].endswith('/btree/navigate.rs'), loc)
            print('Location', off, hex(dest), loc)
        else:
            category, symbol = ref
            marker = {30: '3Utc3now', 276: '6insert17h', 744: 'unwrap_failed'}[off]
            require(category == 'symbol' and marker in symbol, ref)
            if kind == 4:
                require('4base6l1_map18L1Map' in symbol, symbol)
            if kind == 9:
                require(local.slots[actual] == symbol and node.slots[dest] == hex(callee), 'slots')
            else:
                require(actual == local.symbols[symbol] and raw[off-1] == 0xe8, 'direct')
            source_frame = local.frame(local.symbols[symbol])
            target_frame = node.frame(callee)
            helper = dict(symbol=symbol, va=hex(callee), source_length=source_frame['range'],
                          target_length=target_frame['range'],
                          unwind_differences=uw.differences(source_frame, target_frame))
            helpers.append(helper)
            print('edge', off, hex(dest), helper)
        struct.pack_into('<i', placed, off, dest - VA - off - 4)
        mask.update({i: (off, dest) for i in range(off, off+4)})
    require(placed == target, 'placement')
    for i in range(n):
        bad = bytearray(placed)
        bad[i] ^= 1
        accepted = base['compare'](bad, target, rels)['relocation_qualified']
        require(accepted == (i in mask), i)
        if accepted:
            off, dest = mask[i]
            require(destination(bad, VA, off) != dest, i)
    for bad in (raw[:-1], raw + b'\0'):
        try:
            base['compare'](bad, target, rels)
        except ValueError:
            continue
        raise ValueError('wrong extent')
    print('placed', digest(placed), '736 byte and 16 destination mutations rejected; short/long rejected')
    _, wrong, control_fields = extract(path / 'scale')
    require([r for r, _ in control_fields] == rels, 'control fields')
    negative = base['compare'](wrong, target, rels)
    require(negative['non_relocation_difference_offsets'] == [208] and
            struct.unpack_from('<d', wrong, 203)[0] == 179 and
            struct.unpack_from('<d', raw, 203)[0] == 180, 'scale')
    print('179 control', digest(wrong), negative)
    row = dict(start=VA, end=VA+n, source_offset=0, symbol='populate', target_body_sha256=digest(target),
               source_body_sha256=digest(raw), relocations=rels, comparison=score,
               edges=EDGES, cie_sha256=digest(frame['cie']), cfa=frame['cfa'].hex(),
               lsda=frame['lsda'].hex(), sites=frame['sites'])
    return raw, dict(target_sha256=base['SHA'], records=[row], helpers=helpers, scale_control=negative)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    row, = records
    require(row['start'] == VA and row['end'] == VA + 752 and
            row['source_body_sha256'] == bodies_sha and row['comparison']['relocation_qualified'], 'record')
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), component='consensus', target='node115',
                  label='Heartbeat keyed history initialization', start=VA, end=row['end'],
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
                  source=dict(path=path, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, report: census_sha})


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
