"""Offline #115 snapshot and unwind comparisons. Run from repository root."""
import argparse
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path[:0] = ['tools', 'research/work-items/RE-012-node115-delay-schedule-snapshot']
import byte_progress as bp
from fde_extents import eh_frame_records
from verify import Elf, TARGET, TARGET_SHA256, facts, normalize, require

SNAP, TIMED, MAP = 0x4fbb630, 0x4f30810, 0x4f2d6d0
RELOAD = 0x57d2c90
SIZE = {SNAP: 976, RELOAD: 748, TIMED: 57, MAP: 57}
TAIL = [0x64df4a0, 0x52489e0]
DEST = {
    TIMED: TAIL, MAP: TAIL,
    RELOAD: [
        0x64e0990, 0x64e0008, 0x64e0a10, 0x50db930, 0x57b97a0, 0x64dfc28,
        0x432625, 0x582a220, 0x43b857, 0x64e0b18, 0x52489e0, 0x64df4a0,
        0x64f01d8, 0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0,
        0x63f0a50, 0x63f0a50, 0x63f0a50, 0x63f0a50, 0x64df4c0,
    ],
    SNAP: [
        0x5c842e0, 0x5c842e0, 0x5c84210, 0x451210, 0x450170, 0x458d50,
        0x459010, 0x649f950, 0x57d2c90, 0x4e395b0, 0x443c67, 0x582a220,
        0x43b857, 0x64b0c18, 0x64e0b18, 0x5219820, 0x583f8e0, 0x5c842e0,
        0x5c84210, 0x451210, 0x450170, 0x458d50, 0x459010, 0x64e1028,
        0x64e01f8, 0x64e0f38, 0x64a3eb8, 0x64df830, TIMED, 0x64df4c0,
        MAP, 0x64e0f38, 0x64df4c0, 0x63f0a50, 0x64e0f38, 0x64df4c0,
    ],
}
RELATIVE = {
    0x64e0990: 0x1629690, 0x64e0008: 0x154ce40, 0x64e0a10: 0x15027d0,
    0x64dfc28: 0x1457050, 0x64df9f0: 0x5c87d50, 0x63fe268: 0x1568980,
    0x63fe270: 0x155fd80, 0x63fe278: 0x44e31f,
    0x649f950: 0x445db6, 0x64b0c18: 0x4345eb, 0x64a3eb8: 0x4449e9,
    0x64e0b18: 0x150b310, 0x64e1028: 0x1562120, 0x64e01f8: 0x5bb59d0,
    0x64e0f38: 0x5bb5650, 0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab,
    0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0,
}


def record(data, offset):
    length, = struct.unpack_from('<I', data, offset)
    return data[offset:offset + 4 + length]


def extract(out, reload):
    result = {}
    paths = list((out / 'target/release/deps').glob('hl-*.hl.*.rcgu.o'))
    paths.extend((reload / 'target/release/deps').glob('same-*.same.*.rcgu.o'))
    for path in paths:
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            tab = obj.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC':
                    continue
                if sym.name == 'reload':
                    va = RELOAD
                elif '5L1Map' not in sym.name:
                    continue
                elif '7compute' in sym.name:
                    va = SNAP
                elif 'drop_in_place' in sym.name and '6Option' in sym.name:
                    va = TIMED if 'drop_in_placeT' in sym.name else MAP
                else:
                    continue
                text = obj.get_section(sym['st_shndx'])
                body = text.data()
                require(va not in result and sym['st_value'] == 0 and
                        sym['st_size'] == len(body) == SIZE[va], 'symbol extent or duplicate')
                rows = []
                for r in obj.get_section_by_name('.rela' + text.name).iter_relocations():
                    dest = tab.get_symbol(r['r_info_sym'])
                    name = dest.name or obj.get_section(dest['st_shndx']).name
                    rows.append(dict(offset=r['r_offset'], symbol=name, width=4,
                                     kind=r['r_info_type'], addend=r['r_addend']))
                lsda = obj.get_section_by_name('.gcc_except_table.' + sym.name)
                offsets = {}
                for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations():
                    idx = tab.get_symbol(r['r_info_sym'])['st_shndx']
                    if idx == sym['st_shndx'] or (lsda and idx == obj.get_section_index(lsda.name)):
                        require(r['r_info_type'] == 2 and r['r_addend'] == 0, 'FDE PC32')
                        offsets[idx] = r['r_offset']
                start = offsets[sym['st_shndx']] - 8
                if lsda:
                    require(offsets[obj.get_section_index(lsda.name)] == start + 17, 'LSDA PC32')
                fde = record(obj.get_section_by_name('.eh_frame').data(), start)
                result[va] = dict(symbol=sym.name, body=body.hex(), relocations=rows,
                                  fde=fde.hex(), lsda=lsda.data().hex() if lsda else None)
    require(result.keys() == SIZE.keys(), 'missing body')
    return result


def bound(va, code, rows):
    if len(code) != SIZE[va] or len(rows) != len(DEST[va]):
        return False
    for row, addr in zip(rows, DEST[va]):
        off = row['offset']
        disp, = struct.unpack_from('<i', code, off)
        expected = 20 if va == RELOAD and off in (544, 596) else -4
        if row['addend'] != expected or va + off + 4 + disp != addr:
            return False
    return True


def check(va, model, elf, frames):
    size = SIZE[va]
    src = bytes.fromhex(model['body'])
    target = elf.read(va, size)
    rows = model['relocations']
    frame, = [f for f in frames if f['start'] < va + size and f['end'] > va]
    require((frame['start'], frame['end']) == (va, va + size), 'extent')
    native = record(elf.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(model['fde'])
    if va in (SNAP, RELOAD):
        require(fde[12:17] == native[12:17] and fde[21:] == native[21:] + bytes(4),
                'CFI program')
        require(elf.read(frame['lsda'], 76 if va == SNAP else 68).hex() == model['lsda'], 'LSDA')
    else:
        require(fde[:4] + fde[12:] == native[:4] + native[12:] and
                frame['lsda'] is None and model['lsda'] is None, 'drop CFI')
    require(bound(va, target, rows), 'wrong binding')
    comp = bp.compare(src, target, rows)
    diff = comp['non_relocation_difference_offsets']
    require(all(src[r['offset']:r['offset'] + 4] == bytes(4) for r in rows), 'object placeholder')
    print(hex(va), comp['raw_equal_bytes'], '/', size, 'raw,', len(rows), 'bound, residual', diff)
    require(comp['relocation_qualified'], 'non-relocation difference')
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not bound(va, bad, rows) or not bp.compare(src, bad, rows)['relocation_qualified'],
                'accepted mutation')
    require(not bound(va, target[:-1], rows) and not bound(va, target + b'\0', rows), 'size control')
    return dict(start=va, end=va + size, source=model, source_sha256=bp.digest(src),
                target_sha256=bp.digest(target), target_fde=native.hex(), frame=frame,
                destinations=list(map(hex, DEST[va])), bytes=comp, instructions=len(normalize(target, va)))


WINDOW_PREFIX = 'node115-fp-i3927-delay-schedule-'


def build_delta(records, bodies_sha, census_sha):
    require(all(r['bytes']['relocation_qualified'] for r in records), 'unqualified')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    body, evidence = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for index, (va, title) in enumerate(((SNAP, 'Profiled delay schedule snapshot'),
                                         (RELOAD, 'Delay schedule tracked file reload'))):
        r = records[index]
        require(r['start'] == va, 'wrong order')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), label=f'{title} ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va + SIZE[va],
            target_body_sha256=r['target_sha256'], source_kind='first-party clean-room rebuild',
            boundary_basis='Unique FDE, direct caller, complete STT_FUNC and LSDA',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'source', 'relocations']),
            source=dict(path=body, encoding='binary', offset=0 if va == SNAP else SIZE[SNAP],
                        length=SIZE[va], body_sha256=r['source_sha256'])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--reload', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'census.json'
    binary = HERE / 'bodies.bin'
    require(bool(args.build) == bool(args.reload), 'supply both builds')
    if args.build:
        models = extract(args.build, args.reload)
    else:
        require(not args.write, 'write requires a build')
        models = {r['start']: r['source'] for r in json.loads(path.read_text(encoding="utf-8"))['records']}
    data = TARGET.read_bytes()
    require(bp.digest(data) == TARGET_SHA256, 'wrong ELF')
    elf = Elf(data)
    cies, frames = eh_frame_records(data)
    with TARGET.open('rb') as stream:
        rels = ELFFile(stream).get_section_by_name('.rela.dyn').data()
    actual = {a: d for a, t, d in struct.iter_unpack('<QQq', rels) if a in RELATIVE and t == 8}
    require(actual == RELATIVE, 'dynamic binding')
    for call in (0x4f0fd5d, 0x4f10546):
        require(elf.read(call, 5) == b'\xe8' + struct.pack('<i', SNAP - call - 5), 'caller')
    require(elf.read(0x445db6, 23) == b'node/src/connections.rs', 'source location')
    require(elf.read(0x4345eb, 33) == b'base/src/file_mod_time_tracker.rs', 'tracker location')
    require(elf.read(0x458d50, 8) == struct.pack('<d', 1e9) and
            elf.read(0x459010, 8) == struct.pack('<d', float('inf')), 'timing constants')
    message = b'&Error updating FileModTimeTracker for \xc0\x02: \xc0\x00'
    require(elf.read(0x432625, len(message)) == message, 'reload error')
    require(elf.read(0x4fbb706, 5) == b'\xe8' + struct.pack('<i', RELOAD - 0x4fbb70b), 'reload edge')
    cache = [models[RELOAD]['relocations'][i]['symbol'] for i in (12, 13, 14)]
    require(len(set(cache)) == 1 and 'ARGUMENTS' in cache[0], 'cache base')
    records = [check(va, models[va], elf, frames) for va in SIZE]
    for r in records[:2]:
        require(cies[r['frame']['cie']]['personality_slot'] == 0x64efa28, 'personality')
    for va, index in ((TIMED, 28), (MAP, 30)):
        require(models[SNAP]['relocations'][index]['symbol'] == '.text.' + models[va]['symbol'],
                'wrong cleanup type')
    print('Verified all 1838 one-bit mutations and eight extent controls')
    require(models[TIMED]['body'] == models[MAP]['body'], 'twins')
    output = json.dumps(dict(target_sha256=TARGET_SHA256, observations=facts(elf),
                             relative={hex(a): hex(d) for a, d in RELATIVE.items()},
                             records=records), indent=2) + '\n'
    bodies = bytes.fromhex(models[SNAP]['body'] + models[RELOAD]['body'])
    if args.write:
        path.write_text(output, encoding="utf-8")
        binary.write_bytes(bodies)
    require(binary.read_bytes() == bodies, 'source artifact')
    require(path.read_text(encoding="utf-8") == output, 'different result')


if __name__ == '__main__':
    run()
