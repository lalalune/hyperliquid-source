"""RE-012 #3927, offline placement of the startup #115 command result wrapper."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, 'tools')
from freeze_snapshot_115 import direct_calls

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'pool', 'research/work-items/RE-012-node115-greeting-pool-59ea8a0/census.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)
bp, require, rep = pool.bp, pool.require, pool.rep
WINDOW_PREFIX = 'node115-i3927-startup-output-'
VA, END = 0x1536720, 0x1536a01
CALL = 0x1500f1a
# Symbol destinations from the startup-line-count disassembly and ELF RELA.
BINDINGS = {
    '/bin/sh': (2, 0x466adc), '-c': (2, 0x466ada), 'format literal': (2, 0x442e16),
    '7Command3new': (9, 0x64e0ee0), '7Command3arg': (9, 0x64e0ee8),
    '7Command6output': (9, 0x64e0ef0), '11read_output0': (4, 0x1536a10),
    '7process7CommandE': (4, 0x1538460), '7Display3fmt': (2, 0x1531e10),
    '5Debug3fmt': (2, 0x1560030), '12format_inner': (9, 0x64df6e8),
    '5Error3msg': (4, 0x14cbdd0), '9from_utf8': (9, 0x64dfca8),
    '9Utf8ErrorE4from': (4, 0x14cc950), '_rjem_sdallocx': (9, 0x64df4a0),
    '12trim_matches': (4, 0x150caf0), '12handle_error': (9, 0x64df498),
    '_rjem_malloc': (9, 0x64df480), 'memcpy': (9, 0x64df508),
    '16panic_in_cleanup': (9, 0x64df4c0), '7process6OutputE': (4, 0x1538330),
    '_Unwind_Resume': (4, 0x63f0a50),
}
GOT = {
    0x64e0ee0: 0x5c94cb0, 0x64e0ee8: 0x5c94bb0, 0x64e0ef0: 0x5c98260,
    0x64df6e8: 0x141e3a0, 0x64dfca8: 0x16815e0, 0x64df4a0: 0x635de30,
    0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4c0: 0x1680cab,
}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('probe.probe.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
        (obj, sym), = [(f, s) for f in objects.files for s in f['symbols']
                       if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                       and objects.role(f, s) == 'read_output']
        sec = sym['st_shndx']
        body = objects.data(obj, sec)
        require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
        table = obj['symbols']
        rels = [dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                     symbol=objects.name(obj, table[r['r_info_sym']]))
                for off, r in sorted(obj['relocs'][sec].items())]
        literals = {}
        for r in rels:
            if 'anon.' not in r['symbol']:
                continue
            link = obj['relocs'][sec][r['offset']]
            owner, ref = obj, table[link['r_info_sym']]
            if ref['st_shndx'] == 'SHN_UNDEF':
                owner, ref = objects.globals[ref.name]
            data = objects.data(owner, ref['st_shndx'])
            off, size = ref['st_value'], ref['st_size'] or len(data)
            require(0 <= off and off + size <= len(data), 'literal range')
            data = data[off:off + size]
            r['literal_offset'] = off
            role = {b'/bin/sh': '/bin/sh', b'-c': '-c'}.get(data, 'format literal')
            require(role not in literals, 'duplicate literal')
            literals[role] = data.hex()
            r['literal'] = role
        require(len(literals) == 3, 'literal count')
        eh = obj['elf'].get_section_index('.eh_frame')
        lsda = obj['elf'].get_section_index('.gcc_except_table.' + sym.name)
        ptrs = {}
        for off, r in obj['relocs'][eh].items():
            index = table[r['r_info_sym']]['st_shndx']
            if index in (sec, lsda):
                require(index not in ptrs and r['r_info_type'] == 2 and r['r_addend'] == 0, 'FDE pointer')
                ptrs[index] = off
        start = ptrs[sec] - 8
        require(ptrs[lsda] == start + 17, 'LSDA pointer')
        return dict(symbol=sym.name, body=body.hex(), literals=literals, relocations=rels,
                    fde=rep.record(objects.data(obj, eh), start).hex(),
                    lsda=objects.data(obj, lsda).hex())


def place(src, bindings=BINDINGS):
    code = bytearray.fromhex(src['body'])
    seen, destinations = set(), []
    for r in src['relocations']:
        if 'literal' in r:
            name = r['literal']
        else:
            name, = [k for k in bindings if k in r['symbol']]
        kind, addr = bindings[name]
        off = r['offset']
        require((kind, -4, 4) == (r['kind'], r['addend'], r['width']), 'RELA')
        require(0 <= off <= len(code)-4 and code[off:off+4] == bytes(4)
                and seen.isdisjoint(range(off, off+4)), 'placeholder')
        if kind == 4:
            require(code[off-1] == 0xe8, 'direct call')
        elif kind == 9:
            require(code[off-2:off] == bytes.fromhex('ff15'), 'slot call')
        else:
            require(code[off-3:off-1] == bytes.fromhex('488d'), 'address')
        struct.pack_into('<i', code, off, addr + r['addend'] - (VA + off))
        seen.update(range(off, off+4))
        destinations.append(addr)
    require(len(seen) == 112 and set(destinations) == {v for k, v in bindings.values()}, 'coverage')
    return bytes(code), destinations


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require((row['start'], row['end']) == (VA, END) and
            bodies_sha == row['target_sha256'] == row['placed_sha256'], 'placed body')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    window = dict(id=WINDOW_PREFIX+'1536720', component='foundation', target='node115',
                  label='Base command output for startup line count',
                  source_kind='Rust 1.95.0 ThinLTO with symbol-based placement',
                  boundary_basis='Startup GOT caller, complete FDE, STT_FUNC, CFI and LSDA',
                  start=VA, end=END, target_body_sha256=row['target_sha256'], evidence=report,
                  source=dict(path=binary, encoding='binary', offset=0, length=END-VA,
                              body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 3, 'separate builds')
        src, repeat, control = map(extract, args.builds)
        require(src == repeat, 'repeat')
        print('Two independent exports agree')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        src = doc['records'][0]['source']
        control = doc['control']
    placed, dest = place(src)
    image = rep.readers.Image()
    print(rep.readers.SHA)
    cies, frames = pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > VA]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (VA, END, 0x104e3c0, 0x1788dc), 'extent')
    require(not direct_calls(image.data, VA), 'direct calls')
    insn = image.read(CALL, 6, '.text')
    require(image.fdes[0x1500e50] == 0x150128b and insn[:2] == b'\xff\x15' and
            CALL + 6 + struct.unpack_from('<i', insn, 2)[0] == 0x64e0960 and
            image.relative[0x64e0960] == VA, 'caller')
    for name, (kind, addr) in BINDINGS.items():
        if name in src['literals']:
            data = bytes.fromhex(src['literals'][name])
            require(data and image.read(addr, len(data), '.rodata') == data, 'literal')
        elif addr in GOT:
            require(image.relative[addr] == GOT[addr] and GOT[addr] in image.fdes, 'slot ' + hex(addr))
        elif name == 'memcpy':
            require(image.imports[addr] == 'memcpy', 'import')
        elif addr == 0x63f0a50:
            require(image.read(addr, 6).hex() == 'ff2522d70f00', 'resume PLT')
        else:
            require(addr in image.fdes, 'direct')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(src['fde'])
    lsda = bytes.fromhex(src['lsda'])
    print('native', native.hex(), 'object', fde.hex(), 'LSDA', len(lsda), lsda.hex())
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28
            and image.relative[0x64efa28] == 0x5cad7b0 and len(fde) == len(native) + 4
            and native[12:17] == fde[12:17] and native[21:] + bytes(4) == fde[21:]
            and len(lsda) == 52 and image.read(frame['lsda'], len(lsda)) == lsda, 'unwind')
    code = image.read(VA, END-VA, '.text')
    comp = bp.compare(bytes.fromhex(src['body']), code, src['relocations'])
    require(comp['relocation_qualified'] and placed == code, 'body or destination')
    print(hex(VA), comp['raw_equal_bytes'], 'raw,', comp['equal_non_relocation_bytes'],
          'unmasked,', len(dest), 'RELA,', len(placed), 'placed, caller', hex(CALL))
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(not bp.compare(bytes(bad), code, [])['raw_equal'], 'corruption')
    for bad in (placed[:-1], placed+b'\0'):
        try:
            bp.compare(bad, code, [])
        except ValueError:
            continue
        raise ValueError('length accepted')
    for name, (kind, addr) in BINDINGS.items():
        wrong = addr+16
        bad, _ = place(src, {**BINDINGS, name: (kind, wrong)})
        require(bad != code and bp.compare(bad, code, src['relocations'])['relocation_qualified'],
                'misplaced symbol')
    print('Rejected', len(placed), 'mutations, two lengths and', len(BINDINGS), 'wrong bindings')
    early = bytes.fromhex(control['body'])
    require(len(early) == 739, 'early return control')
    try:
        bp.compare(early, code, control['relocations'])
    except ValueError:
        print('early error control rejected', len(early), 'vs', len(code))
    else:
        raise ValueError('early return accepted')
    row = dict(start=VA, end=END, caller=CALL, caller_bytes=insn.hex(), frame=frame,
               target_fde=native.hex(), target_sha256=bp.digest(code), placed_sha256=bp.digest(placed),
               source=src, comparison=comp, destinations=dest, got=list(GOT.items()), memcpy=0x64df508)
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=[row],
                              control=control, control_length=len(early)), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(placed)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == placed, 'export drift')


if __name__ == '__main__':
    main()
