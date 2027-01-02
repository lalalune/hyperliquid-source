"""RE-012 #3927, offline placement of the startup #115 argument join."""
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
WINDOW_PREFIX = 'node115-i3927-startup-join-'
VA, END = 0x15b0450, 0x15b0625
SITES = [0x1500ed6, 0x1501fa6, 0x1502a51, 0x1502e49, 0x154a963, 0x38c49be]
# Static bindings from RE-012-node115-startup-line-count.
BINDINGS = {
    '14spec_from_iter': (4, 0x1541040), '_rjem_sdallocx': (9, 0x64df4a0),
    'anon.': (2, 0x468cca), '4JoinRhE4join': (4, 0x150d100),
    '13drop_in_place': (4, 0x15ad510), '_Unwind_Resume': (4, 0x63f0a50),
}
GOT = {0x64df4a0: 0x635de30}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in sorted(path.glob('probe.probe.*.o')):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
        (obj, sym), = [(f, s) for f in objects.files for s in f['symbols']
                       if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                       and objects.role(f, s) == '<Quoter>::join::<Filter<Copied<Iter<&str>>, render::{closure#0}>>']
        sec = sym['st_shndx']
        body = objects.data(obj, sec)
        require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
        table = obj['symbols']
        rels = [dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                     symbol=objects.name(obj, table[r['r_info_sym']]))
                for off, r in sorted(obj['relocs'][sec].items())]
        literal, = [r for r in rels if r['kind'] == 2]
        owner, space = objects.globals[literal['symbol']]
        separator = objects.data(owner, space['st_shndx'])
        require(space['st_value'] == 0 and space['st_size'] == 1 and separator == b' ', 'separator')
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
        return dict(symbol=sym.name, body=body.hex(), separator=separator.hex(), relocations=rels,
                    fde=rep.record(objects.data(obj, eh), start).hex(),
                    lsda=objects.data(obj, lsda).hex())


def place(src, bindings=BINDINGS):
    code = bytearray.fromhex(src['body'])
    seen, destinations = set(), []
    for r in src['relocations']:
        name, = [k for k in bindings if k in r['symbol']]
        kind, addr = bindings[name]
        off = r['offset']
        require((kind, -4, 4) == (r['kind'], r['addend'], r['width']), 'RELA')
        require(0 <= off <= len(code)-4 and code[off:off+4] == bytes(4)
                and seen.isdisjoint(range(off, off+4)), 'placeholder')
        if kind == 4:
            require(code[off-1] == 0xe8, 'direct call')
        elif kind == 9:
            require(code[off-2:off] == bytes.fromhex('ff15') or
                    code[off-3:off] in (bytes.fromhex('488b2d'), bytes.fromhex('4c8b35')), 'allocator use')
        else:
            require(code[off-3:off] == bytes.fromhex('488d0d'), 'space address')
        struct.pack_into('<i', code, off, addr + r['addend'] - (VA + off))
        seen.update(range(off, off+4))
        destinations.append(addr)
    require(len(seen) == 36 and set(destinations) == {v for k, v in bindings.values()}, 'coverage')
    return bytes(code), destinations


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require((row['start'], row['end']) == (VA, END) and
            bodies_sha == row['target_sha256'] == row['placed_sha256'], 'placed body')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    window = dict(id=WINDOW_PREFIX+'15b0450', component='node-runtime', dependency='vendored-crates', target='node115',
                  label='shlex 1.3.0 Quoter::join for filtered startup arguments',
                  source_kind='Rust 1.95.0 ThinLTO with symbol-based placement',
                  boundary_basis='Six direct calls, complete FDE, STT_FUNC, CFI and LSDA',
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
            (VA, END, 0x10571e4, 0x17ef88), 'extent')
    require(direct_calls(image.data, VA) == list(SITES), 'caller census')
    require(image.fdes[0x1500e50] == 0x150128b and image.read(0x4659f2, 4) == b'wc-l', 'caller')
    for addr in dest:
        if addr == 0x468cca:
            require(src['separator'] == '20' and image.read(addr, 1) == b' ', 'separator')
        elif addr in GOT:
            require(image.relative[addr] == GOT[addr] and GOT[addr] in image.fdes, 'slot')
        elif addr == 0x63f0a50:
            require(image.read(addr, 6).hex() == 'ff2522d70f00', 'resume PLT')
        else:
            require(addr in image.fdes, 'direct')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(src['fde'])
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28
            and image.relative[0x64efa28] == 0x5cad7b0 and native[:4] == fde[:4]
            and native[12:17] == fde[12:17] and native[21:] == fde[21:]
            and image.read(frame['lsda'], 24).hex() == src['lsda'], 'unwind')
    code = image.read(VA, END-VA, '.text')
    comp = bp.compare(bytes.fromhex(src['body']), code, src['relocations'])
    require(comp['relocation_qualified'] and placed == code, 'body or destination')
    print(hex(VA), comp['raw_equal_bytes'], 'raw,', comp['equal_non_relocation_bytes'],
          'unmasked,', len(dest), 'RELA,', len(placed), 'placed, 24 LSDA bytes, six callers')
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
    print('Rejected 469 byte mutations, two lengths and six wrong bindings')
    neg = bp.compare(bytes.fromhex(control['body']), code, control['relocations'])
    require(neg['equal_non_relocation_bytes'] == 417 and not neg['relocation_qualified'], '8 CGUs')
    print('8 CGU differences outside fields', neg['non_relocation_difference_offsets'])
    row = dict(start=VA, end=END, callers=SITES, frame=frame,
               target_fde=native.hex(), target_sha256=bp.digest(code), placed_sha256=bp.digest(placed),
               source=src, comparison=comp, destinations=dest, got=list(GOT.items()))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=[row],
                              control=control, control_comparison=neg), indent=2)+'\n'
    if args.write:
        report.write_text(payload)
        binary.write_bytes(placed)
    require(report.read_text() == payload and binary.read_bytes() == placed, 'export drift')


if __name__ == '__main__':
    main()
