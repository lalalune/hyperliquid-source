"""RE-012 #3927. LockLatch result replacement and panic cleanup."""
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
WINDOW_PREFIX = 'node115-i3927-greeting-lock-'
START, END, SITE = 0x56615f0, 0x56617f2, 0x4f0d546
GOT = {0x64e5be0: 0x5a8b8e0, 0x64df4a0: 0x635de30,
       0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab,
       0x64e6fb8: 0x5bbf660, 0x64dfe88: 0x5bb19f0, 0x64dfe90: 0x6500090}
DEST = [-0x488, 0x5444fa0, 0x64e5be0, 0x64df4a0, 0x565be80,
        0x928cb4, 0x64a88b0, 0x64df730, 0x64ab630, 0x64df830, 0x64df4a0,
        0x64e6fb8, 0x64df4c0, 0x64dfe88, 0x64dfe90,
        -0x460, -0x458]


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
    obj, sym = pool.one_function(objects, '<StackJob<LatchRef<LockLatch>,')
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
        elif kind == 2:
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
    # The same object set must supply the actual outlined setter.
    setter, = [(f, s) for f in objects.files for s in f['symbols']
               if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
               and objects.role(f, s) == '<LatchRef<LockLatch> as Latch>::set']
    return dict(setter_length=setter[1]['st_size'], symbol=sym.name, role=objects.role(obj, sym), body=body.hex(),
                relocations=rels, fde=rep.record(objects.data(obj, eh), start).hex(),
                lsda=objects.data(obj, lsda).hex())


def matches(code, source):
    body = bytes.fromhex(source['body'])
    if len(code) != END-START or len(body) != len(code):
        return False
    try:
        if not bp.compare(body, code, source['relocations'])['relocation_qualified']:
            return False
    except ValueError:
        return False
    for r, dest in zip(source['relocations'], DEST, strict=True):
        field = struct.unpack_from('<i', code, r['offset'])[0]
        if r['kind'] not in (22, 23):
            field += START + r['offset'] - r['addend']
        if field != dest:
            return False
    return True


def check(image, source):
    require(image.read(SITE, 7, '.text') == b'\x48\x8d\x35'+struct.pack('<i', START-SITE-7), 'callback')
    cies, frames = pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > START]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (START, END, 0x1368934, 0x3bc450), 'extent')
    require(image.fdes[0x565be80] - 0x565be80 == source['setter_length'] == 305, 'setter length')
    native = rep.record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and native[:4] == fde[:4]
            and native[12:17] == fde[12:17] and native[21:] == fde[21:]
            and image.read(frame['lsda'], 60).hex() == source['lsda'], 'unwind')
    code = image.read(START, END-START, '.text')
    body = bytes.fromhex(source['body'])
    require(matches(code, source), 'body or operand')
    locations = []
    for i, (r, addr) in enumerate(zip(source['relocations'], DEST, strict=True)):
        kind = r['kind']
        require(r['addend'] == {15: 0, 16: 8}.get(i, -4), 'addend')
        if i == 0:
            require(kind == 22 and 'WORKER_THREAD_STATE' in r['symbol'], 'worker TLS')
        elif i >= 15:
            require(kind == 23 and 'LOCAL_PANIC_COUNT' in r['symbol'] and
                    r['tls_offset'] == -0x460, 'panic TLS')
        elif addr in GOT:
            require(kind == 9 and image.relative[addr] == GOT[addr], 'GOT')
        elif addr in (0x565be80, 0x5444fa0):
            name = 'Latch3set' if addr == 0x565be80 else 'install'
            require(kind == 4 and addr in image.fdes and name in r['symbol'], 'direct')
        elif addr == 0x928cb4:
            require(kind == 2 and len(r['bytes']) == 108 and
                    image.read(addr, 54, '.rodata').hex() == r['bytes'], 'assertion')
        else:
            name, line, col = r['location']
            size, row, column = struct.unpack('<QII', image.read(addr+8, 16, '.data.rel.ro'))
            path = image.read(image.relative[addr], size, '.rodata')
            require(kind == 2 and path.endswith(name.encode()) and
                    (line, col) == (row, column), 'Location')
            locations.append([hex(addr), hex(image.relative[addr]), size, name, line, col])
    comp = bp.compare(body, code, source['relocations'])
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not matches(bad, source), 'corruption')
    require(not matches(code[:-1], source) and not matches(code+b'\0', source), 'length')
    print(hex(START), comp['raw_equal_bytes'], '/', len(code), 'raw,', len(DEST), 'fields,',
          comp['equal_non_relocation_bytes'], 'unmasked, 60 LSDA, rejected', len(code), 'flips + 2 lengths')
    return dict(start=START, end=END, callback_site=SITE, frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, destinations=list(map(hex, DEST)), locations=locations,
                got={hex(k): hex(v) for k, v in GOT.items()})
def build_delta(records, bodies_sha, census_sha):
    row, = records
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    require(row['comparison']['relocation_qualified'] and row['source_sha256'] == bodies_sha, 'row')
    window = dict(id=WINDOW_PREFIX+'56615f0', component='node-runtime', target='node115',
                  dependency='vendored-crates', label='Rayon 1.12.1 LockLatch snapshot job execute',
                  source_kind='rustc 1.95.0 ThinLTO dependency rebuild',
                  boundary_basis='Callback LEA, unique FDE, object STT_FUNC, CFI and LSDA',
                  start=START, end=END, target_body_sha256=row['target_sha256'], evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'source', 'relocations']),
                  source=dict(path=binary, encoding='binary', offset=0, length=END-START,
                              body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = rep.readers.Image()
    print(rep.readers.SHA)
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 3, 'separate builds')
        a, b, default = map(extract, args.builds)
        require(a == b, 'repeat')
        print('Two independent callback exports agree')
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        a, default = doc['records'][0]['source'], doc['default']
    record = check(image, a)
    body = bytes.fromhex(default['body'])
    require(len(body) == 488 and not matches(image.read(START, END-START), default), 'cold threshold control')
    print('default rejected', len(body), bp.digest(body))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=[record],
                              default=default), indent=2)+'\n'
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bytes.fromhex(a['body']))
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes().hex() == a['body'], 'export drift')


if __name__ == '__main__':
    main()
