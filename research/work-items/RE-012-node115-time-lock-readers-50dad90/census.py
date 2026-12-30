"""Offline #115 time-lock reader comparisons. Run from repository root."""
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
from verify import Elf, TARGET, TARGET_SHA256, normalize, require

RECORD, WRAPPER = 0x50dcaa0, 0x5258aa0
FLAG, BOOL = 0x50dad90, 0x5258670
SIZE = {RECORD: 889, FLAG: 852, WRAPPER: 277, BOOL: 270}
FREE = 0x64df4a0
COMMON = [
    0x64e0948, 0x64e0950, 0x4fcd700, 0x446b15, 0x582a220, 0x43b857, 0x64df6e8,
    0x4ece230, 0x64e0938, 0x91c30a, 0x159fca0, 0x64e09b8, 0x50dd470, 0x64e09c0, 0x50dd4f0,
]
DEST = {
    FLAG: [0x64e0950] + COMMON + [FREE, BOOL, 0x50dd610, FREE, 0x4788360, FREE, FREE,
                                 0x50dd570, FREE, FREE, 0x63f0a50],
    BOOL: [0x525f900, FREE, 0x5259050, FREE, 0x63f0a50],
    RECORD: COMMON + [FREE, WRAPPER, 0x50dd610, FREE, 0x4a37250, 0x50dd570, FREE, FREE, 0x63f0a50],
    WRAPPER: [0x526b810, FREE, 0x5259050, FREE, 0x63f0a50],
}
RELATIVE = {
    0x64e0948: 0x1500c10, 0x64e0950: 0x1500d20, 0x64df6e8: 0x141e3a0,
    0x64e0938: 0x5cab560, 0x64e09b8: 0x5ca4d50, 0x64e09c0: 0x5ca4940,
    FREE: 0x635de30, 0x64efa28: 0x5cad7b0,
}
LITERALS = {
    0x435d62: b"\xc0//hyperliquid_data/spawn_visor_time_lock_alerter\x00",
    0x446b15: b"\x0emissing file: \xc0\x00", 0x43b857: b"\xc0\x00", 0x91c30a: b"rmp",
    0x91f9b7: b"seen_timebinary_hashsocially_verifiedquorum_verified",
}


def record(data, offset):
    length, = struct.unpack_from('<I', data, offset)
    return data[offset:offset + 4 + length]


def extract(out, reader, wrapper):
    result = {}
    for path in (out / 'target/release/deps').glob('ip_config_reader-*.reload-*.o.rcgu.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            tab = obj.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC':
                    continue
                if ('5model14read_from_file17h' if reader == RECORD else '5model8optional') in sym.name:
                    va = reader
                elif '10serde_json2de10from_trait' in sym.name:
                    va = wrapper
                else:
                    continue
                result[va] = extract_symbol(obj, tab, sym, va, result)
    linked = out / 'target/release/ip-config-reader'
    image = Elf(linked.read_bytes())
    with linked.open('rb') as stream:
        symbols = ELFFile(stream).get_section_by_name('.symtab')
        sym, = symbols.get_symbol_by_name(result[reader]['symbol'])
        body = image.read(sym['st_value'], SIZE[reader])
        for row, dst in zip(result[reader]['relocations'], DEST[reader]):
            if dst in LITERALS:
                off = row['offset']
                addr = sym['st_value'] + off + 4 + struct.unpack_from('<i', body, off)[0]
                require(image.read(addr, len(LITERALS[dst])) == LITERALS[dst], 'linked literal')
    require(result.keys() == {reader, wrapper}, 'missing body')
    return result


def extract_symbol(obj, tab, sym, va, result):
    text = obj.get_section(sym['st_shndx'])
    body = text.data()
    require(va not in result and sym['st_value'] == 0 and
            sym['st_size'] == len(body) == SIZE[va], 'symbol extent or duplicate')
    rows = []
    for r in obj.get_section_by_name('.rela' + text.name).iter_relocations():
        dest = tab.get_symbol(r['r_info_sym'])
        name = dest.name or obj.get_section(dest['st_shndx']).name
        target = DEST[va][len(rows)]
        require(r['r_info_type'] in (2, 4, 9) and
                (r['r_info_type'] == 9) == (target in RELATIVE), 'relocation kind')
        if target in LITERALS and isinstance(dest["st_shndx"], int):
            section = obj.get_section(dest['st_shndx'])
            value = dest['st_value']
            literal = LITERALS[target]
            require(section.data()[value:value + len(literal)] == literal, 'object literal')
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
    return dict(symbol=sym.name, body=body.hex(), relocations=rows,
                fde=fde.hex(), lsda=lsda.data().hex() if lsda else None)


def bound(va, code, rows):
    if len(code) != SIZE[va] or len(rows) != len(DEST[va]):
        return False
    for row, addr in zip(rows, DEST[va]):
        off = row['offset']
        disp, = struct.unpack_from('<i', code, off)
        expected = -4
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
    require(fde[12:17] == native[12:17] and fde[21:] == native[21:] and fde[:4] == native[:4],
            'CFI program')
    require(elf.read(frame['lsda'], 32 if va in (RECORD, FLAG) else 20).hex() == model['lsda'], 'LSDA')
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


WINDOW_PREFIX = 'node115-fp-i3927-time-lock-read-'


def build_delta(records, bodies_sha, census_sha):
    require(all(r['bytes']['relocation_qualified'] for r in records), 'unqualified')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    body, evidence = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for index, (va, title) in enumerate([(RECORD, 'Time-lock monitor record reader'),
                                         (FLAG, 'Time-lock alerter enable flag')]):
        r = records[index]
        require(r['start'] == va, 'wrong order')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), label=f'{title} ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va + SIZE[va],
            target_body_sha256=r['target_sha256'], source_kind='first-party clean-room rebuild',
            boundary_basis='Unique FDE, direct caller, complete STT_FUNC and LSDA',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'source', 'relocations']),
            source=dict(path=body, encoding='binary', offset=0 if va == RECORD else SIZE[RECORD],
                        length=SIZE[va], body_sha256=r['source_sha256'])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--flag', type=Path)
    args = parser.parse_args()
    require(bool(args.flag) == bool(args.build), 'supply both builds')
    path = HERE / 'census.json'
    binary = HERE / 'bodies.bin'
    if args.build:
        models = extract(args.build, RECORD, WRAPPER) | extract(args.flag, FLAG, BOOL)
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
    require(elf.read(0x5a69ee1, 5) == b'\xe8' + struct.pack('<i', FLAG - 0x5a69ee6), 'flag edge')
    require(elf.read(0x5a69ea0, 7) == b'\x48\x8d\x35' + struct.pack('<i', 0x435d62 - 0x5a69ea7),
            'flag path')
    for call in (0x5a36d91, 0x5a37b36):
        require(elf.read(call, 5) == b'\xe8' + struct.pack('<i', RECORD - call - 5), 'monitor edge')
    for addr, literal in LITERALS.items():
        require(elf.read(addr, len(literal)) == literal, 'literal')
    records = [check(va, models[va], elf, frames) for va in SIZE]
    for r in records:
        require(cies[r['frame']['cie']]['personality_slot'] == 0x64efa28, 'personality')
    require(models[FLAG]['relocations'][DEST[FLAG].index(BOOL)]['symbol'] ==
            models[BOOL]['symbol'], 'wrong bool helper')
    require(models[RECORD]['relocations'][DEST[RECORD].index(WRAPPER)]['symbol'] ==
            models[WRAPPER]['symbol'], 'wrong JSON helper')
    print('Rejected', sum(SIZE.values()), 'low-bit flips and', 2 * len(SIZE), 'length changes')
    output = json.dumps(dict(target_sha256=TARGET_SHA256,
                             relative={hex(a): hex(d) for a, d in RELATIVE.items()},
                             records=records), indent=2) + '\n'
    bodies = bytes.fromhex(models[RECORD]['body'] + models[FLAG]['body'])
    if args.write:
        path.write_text(output, encoding="utf-8")
        binary.write_bytes(bodies)
    require(binary.read_bytes() == bodies, 'source artifact')
    require(path.read_text(encoding="utf-8") == output, 'different result')


if __name__ == '__main__':
    run()
