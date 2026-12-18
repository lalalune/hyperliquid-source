"""RE-012 #3927. Node 115 cold-quorum Rayon jobs and their landing pads."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'pool', 'research/work-items/RE-012-node115-greeting-pool-59ea8a0/census.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)
bp, require, rep = pool.bp, pool.require, pool.rep
WINDOW_PREFIX = 'node115-i3927-quorum-jobs-'
LOCK, SPIN, COLD_DROP, CROSS_DROP = 0x565cfe0, 0x5662cb0, 0x4f2ea60, 0x5a40a00
INSTALL, WORKER = 0x5444cb0, 0x59ed8f0
# End VA, incoming site, FDE, LSDA, exception table length, object role prefix.
CASES = {
    LOCK: (0x565d221, 0x4f0a767, 0x1368010, 0x3bbcec, 52, '<StackJob<LatchRef<LockLatch>,'),
    SPIN: (0x5662f70, 0x59e845f, 0x1368c94, 0x3bc674, 64, '<StackJob<SpinLatch,'),
    COLD_DROP: (0x4f2eb40, 0x4f0a8fd, 0x130c5ec, 0x383dbc, 16, 'drop_in_place::<StackJob<LatchRef<LockLatch>,'),
    CROSS_DROP: (0x5a40ae0, 0x59e85b3, 0x13a3b8c, 0x3e5134, 16, 'drop_in_place::<StackJob<SpinLatch,'),
}
PARTIAL = {INSTALL: '<ThreadPool>::install::', WORKER: '<Registry>::in_worker::'}
GOT = {0x64df4a0: (0x635de30, 'sdallocx'), 0x64e0be0: (0x5bc2520, 'drop_slow'),
       0x64df730: (0x1680e60, 'panic'), 0x64df830: (0x1680c10, 'unwrap_failed'),
       0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64e6fb8: (0x5bbf660, 'AbortIfPanic'),
       0x64dfe88: (0x5bb19f0, 'panic_cleanup'), 0x64dfe90: (0x6500090, 'GLOBAL_PANIC_COUNT')}
DIRECT = {INSTALL: 'cold_check', 0x565be80: 'Latch3set', 0x5bc0de0: 'wake_specific_thread',
          0x63f0a50: '_Unwind_Resume'}
HEAD = [-0x488, INSTALL, 0x64df4a0, 0x64df4a0]
FAIL = [0x64df730, 0x64ab630, 0x64df830, 0x64df4a0]
TAIL = [0x64e6fb8, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x458]
DROP = [0x64df4a0]*4 + [0x63f0a50]
DEST = {LOCK: [*HEAD, 0x565be80, 0x928cb4, 0x64a88b0, *FAIL, *TAIL],
        SPIN: [*HEAD, 0x5bc0de0, 0x64e0be0, 0x928cb4, 0x64a88c8, *FAIL, 0x64e0be0, 0x64df4c0, *TAIL],
        COLD_DROP: DROP, CROSS_DROP: DROP}


def extract(objects, va):
    prefix = PARTIAL[va] if va in PARTIAL else CASES[va][-1]
    (obj, sym), = [(f, s) for f in objects.files for s in f['symbols']
                   if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                   and 'cold_check' in s.name and objects.role(f, s).startswith(prefix)
                   and (va not in (LOCK, SPIN) or objects.role(f, s).endswith('::execute'))]
    sec = sym['st_shndx']
    body = objects.data(obj, sec)
    require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
    table = obj['symbols']
    rels = []
    for off, r in sorted(obj['relocs'][sec].items()):
        ref = table[r['r_info_sym']]
        kind = r['r_info_type']
        row = dict(offset=off, width=4, kind=kind, addend=r['r_addend'],
                   symbol=objects.name(obj, ref), role=objects.role(obj, ref))
        if kind == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        elif kind == 23:
            row['tls_offset'] = -0x460
        elif kind == 2 and va in CASES:
            row.update(objects.constant(obj, ref, r['r_addend'], sym))
        rels.append(row)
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
    return dict(symbol=sym.name, role=objects.role(obj, sym), body=body.hex(),
                relocations=rels, fde=rep.record(objects.data(obj, eh), start).hex(),
                lsda=objects.data(obj, lsda).hex())


def build(path, addresses):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.node.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
        return [extract(objects, va) for va in addresses]


def matches(va, code, source):
    body = bytes.fromhex(source['body'])
    fields = source['relocations']
    if len(code) != CASES[va][0]-va or len(body) != len(code) or len(fields) != len(DEST[va]):
        return False
    try:
        if not bp.compare(body, code, fields)['relocation_qualified']:
            return False
    except ValueError:
        return False
    for r, dest in zip(fields, DEST[va], strict=True):
        field = struct.unpack_from('<i', code, r['offset'])[0]
        if r['kind'] not in (22, 23):
            field += va + r['offset'] - r['addend']
        if field != dest:
            return False
    return True


def check(image, cies, frames, va, source):
    end, site, frame_va, lsda_va, size, role = CASES[va]
    require(source['role'].startswith(role) and 'cold_check' in source['role'], 'job identity')
    op = b'\x48\x8d\x35' if va in (LOCK, SPIN) else b'\xe8'
    length = len(op)+4
    require(image.read(site, length, '.text') == op+struct.pack('<i', va-site-length), 'xref')
    frame, = [f for f in frames if f['start'] < end and f['end'] > va]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (va, end, frame_va, lsda_va), 'extent')
    native = rep.record(image.read(frame_va, 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and native[:4] == fde[:4]
            and native[12:17] == fde[12:17] and native[21:] == fde[21:]
            and image.read(lsda_va, size).hex() == source['lsda'], 'unwind')
    code = image.read(va, end-va, '.text')
    body = bytes.fromhex(source['body'])
    require(matches(va, code, source), 'body or operand')
    locations = []
    for r, addr in zip(source['relocations'], DEST[va], strict=True):
        kind = r['kind']
        require(r['addend'] == {-0x460: 0, -0x458: 8}.get(addr, -4), 'addend')
        if addr == -0x488:
            require(kind == 22 and 'WORKER_THREAD_STATE' in r['symbol'], 'worker TLS')
        elif addr < 0:
            require(kind == 23 and 'LOCAL_PANIC_COUNT' in r['symbol'] and
                    r['tls_offset'] == -0x460, 'panic TLS')
        elif addr in GOT:
            target, name = GOT[addr]
            require(kind == 9 and image.relative[addr] == target and name in r['symbol'], 'GOT '+r['symbol'])
        elif addr in DIRECT:
            require(kind == 4 and (addr in image.fdes or addr == 0x63f0a50)
                    and DIRECT[addr] in r['symbol'], 'direct '+r['symbol'])
        elif addr == 0x928cb4:
            require(kind == 2 and len(r['bytes']) == 108 and
                    image.read(addr, 54, '.rodata').hex() == r['bytes'], 'assertion')
        else:
            name, line, col = r['location']
            path_len, row, column = struct.unpack('<QII', image.read(addr+8, 16, '.data.rel.ro'))
            path = image.read(image.relative[addr], path_len, '.rodata')
            require(kind == 2 and path.endswith(name.encode()) and
                    (line, col) == (row, column), 'Location')
            locations.append([hex(addr), hex(image.relative[addr]), path_len, name, line, col])
    comp = bp.compare(body, code, source['relocations'])
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not matches(va, bad, source), 'corruption')
    require(not matches(va, code[:-1], source) and not matches(va, code+b'\0', source), 'length')
    print(hex(va), comp['raw_equal_bytes'], '/', len(code), 'raw,', len(DEST[va]), 'fields,',
          comp['equal_non_relocation_bytes'], 'unmasked,', size, 'LSDA, rejected', len(code), 'flips + 2 lengths')
    return dict(start=va, end=end, site=site, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, destinations=list(map(hex, DEST[va])), locations=locations,
                got={hex(k): hex(GOT[k][0]) for k in DEST[va] if k in GOT})


INFO = {LOCK: ('vendored-crates', 'Rayon LockLatch cold quorum execution'),
        SPIN: ('vendored-crates', 'Rayon SpinLatch cold quorum execution'),
        COLD_DROP: ('rust-core', 'Drop cold quorum LockLatch StackJob'),
        CROSS_DROP: ('rust-core', 'Drop cold quorum SpinLatch StackJob')}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    rows = []
    offset = 0
    for i, (va, row) in enumerate(zip(INFO, records, strict=True)):
        end = CASES[va][0]
        dep, label = INFO[va]
        require((row['start'], row['end']) == (va, end) and
                row['comparison']['relocation_qualified'], 'row')
        rows.append(dict(id=WINDOW_PREFIX + format(va, 'x'), component='node-runtime',
                         target='node115', dependency=dep, label=label,
                         source_kind='rustc 1.95.0 ThinLTO dependency rebuild',
                         boundary_basis='Callback reference or direct call, complete FDE, object STT_FUNC, CFI and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
                         source=dict(path=binary, encoding='binary', offset=offset, length=end-va,
                                     body_sha256=row['source_sha256'])))
        offset += end-va
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = rep.readers.Image()
    cies, frames = pool.counter.eh_frame_records(image.data)
    print(rep.readers.SHA)
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 4, 'separate builds')
        a, b, warm, single = args.builds
        selected = build(a, CASES)
        require(selected == build(b, CASES), 'repeat')
        print('Two independent exports agree')
        controls = build(warm, CASES)
        partial = build(single, PARTIAL)
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        selected = [r['source'] for r in doc['records']]
        controls = doc['controls']
        partial = doc['partial']
    records = [check(image, cies, frames, va, src) for va, src in zip(CASES, selected, strict=True)]
    for va, other, size in zip(CASES, controls, (562, 679, 193, 193), strict=True):
        code = image.read(va, CASES[va][0]-va)
        require(len(bytes.fromhex(other['body'])) == size and not matches(va, code, other), 'warm')
        print(hex(va), 'default cold threshold rejected', size, 'vs', len(code))
    for va, other in zip((COLD_DROP, CROSS_DROP), selected[3:1:-1], strict=True):
        code = image.read(va, 224)
        comp = bp.compare(bytes.fromhex(other['body']), code, other['relocations'])
        require(not matches(va, code, other) and not comp['relocation_qualified'], 'swapped job')
        print(hex(va), 'swapped drop rejected', comp['non_relocation_difference_offsets'])
    residual = []
    for va, src in zip(PARTIAL, partial, strict=True):
        code = image.read(va, image.fdes[va]-va)
        comp = bp.compare(bytes.fromhex(src['body']), code, src['relocations'])
        require(len(comp['non_relocation_difference_offsets']) == 16, 'partial delta')
        residual.append(dict(start=va, target_sha256=bp.digest(code), comparison=comp))
        print(hex(va), 'single job unmatched', comp['raw_equal_bytes'], '/', len(code), 'raw,',
              comp['non_relocation_difference_offsets'])
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=records, controls=controls,
                              partial=partial, residual=residual), indent=2)+'\n'
    bodies = b''.join(bytes.fromhex(s['body']) for s in selected)
    if args.write:
        report.write_text(payload)
        binary.write_bytes(bodies)
    require(report.read_text() == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
