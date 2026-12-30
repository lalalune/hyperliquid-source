"""RE-012 #3927, offline placement of the shared #115 state/hash worker."""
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
    'pool', HERE.parent/'RE-012-node115-greeting-pool-59ea8a0/census.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)
bp, require, rep = pool.bp, pool.require, pool.rep
WINDOW_PREFIX = 'node115-fp-i3927-quorum-worker-'
VA, END = 0x5484670, 0x54848d5
SITES = {0x4fc361c: 0x4fc3490, 0x4fc3764: 0x4fc3490, 0x5444cdf: 0x5444cb0,
         0x56604a0: 0x5660430, 0x566b340: 0x566b2d0, 0x59ed94a: 0x59ed8f0}
# RE-008 hardfork hashes and L1 hash input, RE-009 reduction placement.
# Addresses name symbols or GOT slots, independent of the field offsets.
BINDINGS = {
    '6encode': (4, 0x4e48ee0), '4tree': (4, 0x4e46090),
    '6digest': (9, 0x64e7820), '7combine': (4, 0x452aab0),
    '12ReductionRow': (4, 0x5b26420), '13ReductionNode': (4, 0x563a8e0),
    '_rjem_sdallocx': (9, 0x64df4a0), 'panic_in_cleanup': (9, 0x64df4c0),
    '_Unwind_Resume': (4, 0x63f0a50),
}
GOT = {0x64e7820: 0x41c5140, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.node.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
        (obj, sym), = [(f, s) for f in objects.files for s in f['symbols']
                       if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                       and objects.role(f, s) == 'compute']
        sec = sym['st_shndx']
        body = objects.data(obj, sec)
        require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
        table = obj['symbols']
        rels = [dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                     symbol=objects.name(obj, table[r['r_info_sym']]))
                for off, r in sorted(obj['relocs'][sec].items())]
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
        return dict(symbol=sym.name, body=body.hex(), relocations=rels,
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
        require(code[off-1] == 0xe8 if kind == 4 else code[off-2:off] == b'\xff\x15', 'call')
        struct.pack_into('<i', code, off, addr + r['addend'] - (VA + off))
        seen.update(range(off, off+4))
        destinations.append(addr)
    require(len(seen) == 60 and set(destinations) == {v for k, v in bindings.values()}, 'coverage')
    return bytes(code), destinations


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require((row['start'], row['end']) == (VA, END) and
            bodies_sha == row['target_sha256'] == row['placed_sha256'], 'placed body')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    window = dict(id=WINDOW_PREFIX+'5484670', component='abci', target='node115',
                  label='ABCI serialized state, height and root for cold quorum and hardfork hashes',
                  source_kind='Rust 1.95.0 ThinLTO with symbol-based call placement',
                  boundary_basis='Six direct calls, complete FDE, STT_FUNC, CFI and LSDA',
                  start=VA, end=END, target_body_sha256=row['target_sha256'], evidence=report,
                  source=dict(path=binary, encoding='binary', offset=0, length=END-VA,
                              body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 4, 'separate builds')
        src, repeat, cold, public = map(extract, args.builds)
        require(src == repeat, 'repeat')
        print('Two independent exports agree')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        src = doc['records'][0]['source']
        cold, public = doc['controls']
    placed, dest = place(src)
    image = rep.readers.Image()
    print(rep.readers.SHA)
    cies, frames = pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > VA]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (VA, END, 0x1352d58, 0x3aac74), 'extent')
    require(direct_calls(image.data, VA) == list(SITES), 'caller census')
    for site, owner in SITES.items():
        require(owner <= site and site+5 <= image.fdes[owner], 'caller extent')
    for addr in dest:
        if addr in GOT:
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
            and image.read(frame['lsda'], 56).hex() == src['lsda'], 'unwind')
    code = image.read(VA, END-VA, '.text')
    comp = bp.compare(bytes.fromhex(src['body']), code, src['relocations'])
    require(comp['relocation_qualified'] and placed == code, 'body or destination')
    print(hex(VA), comp['raw_equal_bytes'], 'raw,', comp['equal_non_relocation_bytes'],
          'unmasked,', len(dest), 'RELA,', len(placed), 'placed, 56 LSDA bytes, six callers')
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
        wrong = 0x2312020 if name == '12ReductionRow' else addr+16
        bad, _ = place(src, {**BINDINGS, name: (kind, wrong)})
        require(bad != code and bp.compare(bad, code, src['relocations'])['relocation_qualified'],
                'misplaced symbol')
    print('Rejected 613 byte mutations, two lengths and nine wrong bindings')
    neg = bp.compare(bytes.fromhex(public['body']), code, public['relocations'])
    require(not neg['relocation_qualified'] and len(bytes.fromhex(cold['body'])) == 554, 'controls')
    print('Cold threshold 15 gives 554 bytes. Default visibility differences outside fields',
          len(neg['non_relocation_difference_offsets']))
    row = dict(start=VA, end=END, callers=[[s, a] for s, a in SITES.items()], frame=frame,
               target_fde=native.hex(), target_sha256=bp.digest(code), placed_sha256=bp.digest(placed),
               source=src, comparison=comp, destinations=dest, got=list(GOT.items()))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=[row],
                              controls=[cold, public], visibility_comparison=neg), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(placed)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == placed, 'export drift')


if __name__ == '__main__':
    main()
