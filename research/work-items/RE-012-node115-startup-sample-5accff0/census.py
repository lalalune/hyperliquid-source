"""RE-012 #3927. Place the two complete startup height sampling specializations."""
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
WINDOW_PREFIX = 'node115-i3927-startup-sample-'
COLLECT, FOLD = 0x5accff0, 0x543dab0
# End, incoming call, FDE, LSDA, exception table size, object role fragment.
CASES = {
    COLLECT: (0x5acd160, 0x595b2d2, 0x13aee68, 0x3ef0c4, 48, 'SpecFromIterNested'),
    FOLD: (0x543dc44, 0x5acd0dc, 0x134f914, 0x3a86f0, 40, ' as Iterator>::fold'),
}
# VAs from the startup-end-height-window packet. Each reference is placed
# by object symbol role, independently of its offset and call displacement.
BINDINGS = {
    'handle_error': 0x64df498, '_rjem_malloc': 0x64df480,
    ' as Iterator>::fold': FOLD, 'do_reserve_and_handle': 0x5963a10,
    '<IntoIter<String, SetValZST> as Drop>::drop': 0x5251590,
    'panic_in_cleanup': 0x64df4c0, 'drop_in_place::<Vec<Result<u64, Error>>>': 0x5b27790,
    '_Unwind_Resume': 0x63f0a50, '::next_back': 0x5152d00, 'end_height': 0x595b520,
    '_rjem_sdallocx': 0x64df4a0, '::dying_next': 0x51ded00,
}
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830,
       0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('hl.node.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objs = rep.readers.Objects(Path(tmp))
        result = []
        for *_, pattern in CASES.values():
            (obj, sym), = [(f, s) for f in objs.files for s in f['symbols']
                           if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                           and pattern in objs.role(f, s)
                           and 'replica_cmds_end_height' in objs.role(f, s)
                           and objs.role(f, s).startswith(('<Map<', '<Vec<'))]
            sec = sym['st_shndx']
            body = objs.data(obj, sec)
            require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
            table = obj['symbols']
            rels = []
            for off, r in sorted(obj['relocs'][sec].items()):
                dst = table[r['r_info_sym']]
                rels.append(dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                                 symbol=objs.name(obj, dst), role=objs.role(obj, dst)))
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
            result.append(dict(symbol=sym.name, role=objs.role(obj, sym), body=body.hex(),
                               relocations=rels, fde=rep.record(objs.data(obj, eh), start).hex(),
                               lsda=objs.data(obj, lsda).hex()))
        return result


def place(va, src, perturb=None):
    code = bytearray.fromhex(src['body'])
    dest = []
    for i, r in enumerate(src['relocations']):
        name, = [k for k in BINDINGS if k in r['role'] and (k != 'end_height' or k == r['role'])]
        addr, off = BINDINGS[name], r['offset']
        kind = 9 if addr in GOT else 4
        require((kind, -4, 4) == (r['kind'], r['addend'], r['width']), 'RELA')
        require(code[off:off+4] == bytes(4), 'nonzero field')
        if va == FOLD and off == 257:
            require(name == '_rjem_sdallocx' and code[off-3:off] == bytes.fromhex('4c8b3d'),
                    'allocator address in R15')
        else:
            require(code[off-1] == 0xe8 if kind == 4 else code[off-2:off] == b'\xff\x15', 'call')
        if i == perturb:
            addr += 16
        struct.pack_into('<i', code, off, addr + r['addend'] - (va + off))
        dest.append(addr)
    return bytes(code), dest


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    rows = []
    for row, va, dep in zip(records, CASES, ('rust-alloc', 'rust-core'), strict=True):
        end = CASES[va][0]
        require((row['start'], row['end']) == (va, end) and
                row['target_sha256'] == row['placed_sha256'], 'placement')
        rows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='node-runtime',
                         dependency=dep, target='node115',
                         label='Startup replica height sample '+('Vec::from_iter' if va == COLLECT else 'Map::fold'),
                         source_kind='Rust 1.95.0 ThinLTO with symbol-based call placement',
                         boundary_basis='Direct caller, complete FDE, STT_FUNC, CFI and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         source=dict(path=binary, encoding='binary', offset=row['offset'], length=end-va,
                                     body_sha256=row['placed_sha256'])))
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 4, 'separate builds')
        sources, repeat, low, high = map(extract, args.builds)
        require(sources == repeat, 'repeat')
        print('Two independent exports agree')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        sources = [r['source'] for r in doc['records']]
        low, high = doc['controls']
    sizes = [[len(bytes.fromhex(s['body'])) for s in pair] for pair in (low, high)]
    print('Thresholds 225 and 500', sizes)
    require(sizes == [[368, 255], [662, 302]], 'controls')
    image = rep.readers.Image()
    print(rep.readers.SHA)
    cies, frames = pool.counter.eh_frame_records(image.data)
    require(direct_calls(image.data, 0x595b520) == [0x543db64], 'directory reader caller')
    require(image.read(0x595b2b9, 12).hex() == '48c784249800000005000000', 'take five')
    require(sources[0]['relocations'][2]['symbol'] == sources[1]['symbol'], 'fold symbol')
    records, bodies = [], b''
    for va, src in zip(CASES, sources, strict=True):
        end, site, fde_va, lsda, size, pattern = CASES[va]
        require(pattern in src['role'] and 'Map<Take<Rev<IntoIter<String>>>' in src['role'], 'type')
        frame, = [f for f in frames if f['start'] < end and f['end'] > va]
        require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
                (va, end, fde_va, lsda), 'extent')
        require(direct_calls(image.data, va) == [site], 'caller')
        native = rep.record(image.read(fde_va, 128), 0)
        fde = bytes.fromhex(src['fde'])
        # Map::fold ends its object FDE with four additional DW_CFA_nop bytes.
        padding = bytes(4) if va == FOLD else b''
        require(cies[frame['cie']]['personality_slot'] == 0x64efa28
                and image.relative[0x64efa28] == 0x5cad7b0 and len(native) + len(padding) == len(fde)
                and native[12:17] == fde[12:17] and native[21:] + padding == fde[21:]
                and image.read(lsda, size).hex() == src['lsda'], 'unwind')
        code = image.read(va, end-va, '.text')
        placed, dest = place(va, src)
        for addr in dest:
            if addr in GOT:
                require(image.relative[addr] == GOT[addr] and GOT[addr] in image.fdes, 'slot')
            elif addr == 0x63f0a50:
                require(image.read(addr, 6).hex() == 'ff2522d70f00', 'resume PLT')
            else:
                require(addr in image.fdes, 'direct')
        comp = bp.compare(bytes.fromhex(src['body']), code, src['relocations'])
        require(comp['relocation_qualified'] and placed == code and len(dest) == 10, 'placement')
        print(hex(va), comp['raw_equal_bytes'], 'raw,', comp['equal_non_relocation_bytes'],
              'unmasked,', len(dest), 'RELA,', len(placed), 'placed,', size, 'LSDA')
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
        for i in range(len(dest)):
            bad, _ = place(va, src, i)
            require(bad != code and bp.compare(bad, code, src['relocations'])['relocation_qualified'],
                    'misplaced symbol')
        records.append(dict(start=va, end=end, offset=len(bodies), caller=site, frame=frame,
                            target_fde=native.hex(), target_sha256=bp.digest(code),
                            placed_sha256=bp.digest(placed), source=src, comparison=comp, destinations=dest))
        bodies += placed
    print('Rejected 772 byte mutations, four lengths and 20 wrong bindings')
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=records,
                              controls=[low, high], got=list(GOT.items())), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
