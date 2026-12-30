"""RE-012 #3927. The same-registry snapshot job and both fallback edges."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'pool', HERE.parent / 'RE-012-node115-greeting-pool-59ea8a0/census.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)
bp, require, rep = pool.bp, pool.require, pool.rep
WINDOW_PREFIX = 'node115-i3927-greeting-worker-'
START, END = 0x59ebeb0, 0x59ec1f7
SITES = [0x4fc2450, 0x4fc2577]
MODE = 0x64f01c0
LOC = 0x63fe278
VTABLE = 0x63fe250
LATCH = 0x64b7070
GOT = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df9f0: 0x5c87d50,
       0x64e5be0: 0x5a8b8e0, 0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
# Symbol bases. For MODE, the two state references have addend +20 (field +24).
DEST = [-0x488, 0x5c842e0, 0x4e48ee0, 0x64df508, 0x64df480, 0x64df508,
        0x64df480, 0x64df508, MODE, 0x5c842e0, 0x5c84210, LATCH, pool.COLD,
        pool.CROSS, 0x64df490, 0x64df490, MODE, MODE, VTABLE, LOC, 0x64df9f0,
        0x64e5be0, 0x64df4c0, 0x5a50710, 0x64df4c0, 0x64df4a0, 0x64df4a0, pool.RESUME]
ROLES = {-0x488: 'WORKER_THREAD_STATE', 0x5c842e0: '<Timespec>::now', 0x4e48ee0: 'encode',
         0x64df508: 'memcpy', 0x64df480: '_rjem_malloc', MODE: 'MODE',
         0x5c84210: '<Timespec>::sub_timespec', LATCH: 'anon.', pool.COLD: '<LocalKey<LockLatch>>::with::',
         pool.CROSS: '<Registry>::in_worker_cross::', 0x64df490: 'handle_alloc_error',
         VTABLE: '.data.rel.ro.', LOC: '.data.rel.ro.', 0x64df9f0: '<Once>::call',
         0x64e5be0: '<Arc<Live>>::drop_slow', 0x64df4c0: 'panic_in_cleanup',
         0x5a50710: 'drop_in_place::<Live>', 0x64df4a0: '_rjem_sdallocx', pool.RESUME: '_Unwind_Resume'}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
    obj, sym = pool.one_function(objects, '<Registry>::in_worker::')
    sec = sym['st_shndx']
    body = objects.data(obj, sec)
    require(sym['st_value'] == 0 and sym['st_size'] == len(body), 'STT_FUNC')
    table = obj['symbols']
    rels, data = [], {}
    for off, r in sorted(obj['relocs'][sec].items()):
        ref = table[r['r_info_sym']]
        role = objects.role(obj, ref)
        kind = r['r_info_type']
        row = dict(offset=off, width=4, kind=kind, addend=r['r_addend'],
                   symbol=objects.name(obj, ref), role=role)
        if kind == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        rels.append(row)
        if kind == 2:
            owner = obj
            if ref['st_shndx'] == 'SHN_UNDEF':
                owner, ref = objects.globals[ref.name]
            key = 'mode' if role == 'MODE' else str(off)
            words = objects.words(owner, ref, 0)
            require(data.setdefault(key, words) == words, 'repeated data')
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
                relocations=rels, data=data, fde=rep.record(objects.data(obj, eh), start).hex(),
                lsda=objects.data(obj, lsda).hex())


def matches(code, source):
    body = bytes.fromhex(source['body'])
    if len(code) != len(body) or len(code) != END-START:
        return False
    try:
        if not bp.compare(body, code, source['relocations'])['relocation_qualified']:
            return False
    except ValueError:
        return False
    for r, addr in zip(source['relocations'], DEST, strict=True):
        off = r['offset']
        field = struct.unpack_from('<i', code, off)[0]
        if r['kind'] != 22:
            field += START + off - r['addend']
        if field != addr:
            return False
    return True


def bindings(image, source):
    for i, (r, addr) in enumerate(zip(source['relocations'], DEST, strict=True)):
        kind = 4
        if addr < 0:
            kind = 22
            require(r['offset'] == 44 and r['relaxation'] == 'gottpoff-ie-le', 'TLS')
        elif addr in (MODE, LOC, VTABLE, LATCH):
            kind = 2
        elif addr == 0x64df508:
            kind = 9
            require(image.imports[addr] == 'memcpy', 'import')
        elif addr in GOT:
            kind = 9
            require(image.relative[addr] == GOT[addr], 'GOT')
        else:
            require(addr in image.fdes or addr == pool.RESUME, 'direct call')
        require(r['kind'] == kind and r['role'].startswith(ROLES[addr])
                and r['addend'] == (20 if i in (8, 17) else -4), 'operand ' + str(i))
    data = source['data']
    pointers = {}
    for key, addr, expected in [('mode', MODE, [0x1568de0, None, None, None]),
                                ('576', LATCH, [0x5a398a0]),
                                ('690', VTABLE, [None, None, None, 0x1568980, 0x155fd80])]:
        for i, (value, target) in enumerate(zip(data[key]['words'], expected, strict=True)):
            slot = addr + i*8
            if target is None:
                require(slot not in image.moved and image.read(slot, 8) ==
                        struct.pack('<Q', value['value']), 'data word')
            else:
                require('role' in value and image.relative[slot] == target and target in image.fdes,
                        'data pointer')
                pointers[hex(slot)] = [value['role'], hex(target)]
    path, line, col = data['697']['location']
    require(image.relative[LOC] == 0x44e31f and
            image.read(LOC+8, 16, '.data.rel.ro') == struct.pack('<QII', len(path), line, col)
            and image.read(0x44e31f, len(path), '.rodata') == path.encode(), 'Once Location')
    return pointers


def check(image, source):
    for site in SITES:
        require(image.read(site, 5, '.text') == b'\xe8'+struct.pack('<i', START-site-5), 'caller')
    cies, frames = pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > START]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (START, END, 0x139ffc8, 0x3e2a0c), 'worker FDE')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and native[:4] == fde[:4]
            and native[12:17] == fde[12:17] and native[21:] == fde[21:]
            and image.read(frame['lsda'], 64).hex() == source['lsda'], 'unwind')
    code = image.read(START, END-START, '.text')
    body = bytes.fromhex(source['body'])
    require(matches(code, source), 'worker body')
    pointers = bindings(image, source)
    comp = bp.compare(body, code, source['relocations'])
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not matches(bad, source), 'corruption')
    require(not matches(code[:-1], source) and not matches(code+b'\0', source), 'length')
    print(hex(START), comp['raw_equal_bytes'], '/', len(code), 'raw,', len(DEST), 'fields,',
          comp['equal_non_relocation_bytes'], 'unmasked, 64 LSDA, rejected', len(code), 'flips + 2 lengths')
    return dict(start=START, end=END, callers=SITES, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, destinations=list(map(hex, DEST)), pointers=pointers,
                got={hex(k): hex(v) for k, v in GOT.items()})


def build_delta(records, bodies_sha, census_sha):
    row, = records
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    require(row['comparison']['relocation_qualified'] and row['source_sha256'] == bodies_sha, 'row')
    window = dict(id=WINDOW_PREFIX+'59ebeb0', component='node-runtime', target='node115',
                  dependency='vendored-crates', label='Rayon 1.12.1 snapshot in_worker with inline builder',
                  source_kind='rustc 1.95.0 ThinLTO dependency rebuild',
                  boundary_basis='Two direct callers, unique FDE, object STT_FUNC, CFI and LSDA',
                  start=START, end=END, target_body_sha256=row['target_sha256'], evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'source', 'relocations']),
                  source=dict(path=binary, encoding='binary', offset=0, length=END-START,
                              body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = rep.readers.Image()
    print(rep.readers.SHA)
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 4, 'separate builds')
        a, b, default, single = map(extract, args.builds)
        require(a == b, 'repeat')
        print('Two independent worker exports agree')
        controls = dict(default=default, single=single)
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        a, controls = doc['records'][0]['source'], doc['controls']
    record = check(image, a)
    for name, other in controls.items():
        body = bytes.fromhex(other['body'])
        require(len(body) == 836 and not matches(image.read(START, END-START), other), 'control')
        print(name, 'rejected', len(body), bp.digest(body))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=[record],
                              controls=controls), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bytes.fromhex(a['body']))
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes().hex() == a['body'], 'export drift')


if __name__ == '__main__':
    main()
