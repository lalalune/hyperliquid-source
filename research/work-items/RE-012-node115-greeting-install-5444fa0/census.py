"""RE-012 #3927. Standalone install closure and cold StackJob cleanup."""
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
WINDOW_PREFIX = 'node115-i3927-greeting-install-'
BUILD, DROP = 0x5444fa0, 0x4f2f520
MODE, LOC, VTABLE = 0x64f01c0, 0x63fe278, 0x63fe250
GOT = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df9f0: 0x5c87d50,
       0x64e5be0: 0x5a8b8e0, 0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
DEST = {
    BUILD: [0x5c842e0, 0x4e48ee0, 0x64df508, 0x64df480, 0x64df508,
            0x64df480, 0x64df508, MODE, 0x5c842e0, 0x5c84210, 0x64df490,
            0x64df490, MODE, MODE, VTABLE, LOC, 0x64df9f0, 0x64e5be0,
            0x64df4c0, 0x5640ee0, 0x64df4c0, 0x64df4a0, 0x64df4a0, pool.RESUME],
    DROP: [0x64e5be0, 0x64df4a0, 0x64df4a0, 0x64df4a0, pool.RESUME],
}
FRAMES = {BUILD: (0x13500d8, 0x3a8ba0, 60), DROP: (0x130c9e0, 0x383eb4, 20)}
SITES = {BUILD: [0x56691a9, 0x566163b], DROP: [0x4f0d695]}
ROLES = {0x5c842e0: '<Timespec>::now', 0x4e48ee0: 'encode',
         0x64df508: 'memcpy', 0x64df480: '_rjem_malloc', MODE: 'MODE',
         0x5c84210: '<Timespec>::sub_timespec', 0x64df490: 'handle_alloc_error',
         VTABLE: '.data.rel.ro.', LOC: '.data.rel.ro.', 0x64df9f0: '<Once>::call',
         0x64e5be0: '<Arc<Live>>::drop_slow', 0x64df4c0: 'panic_in_cleanup',
         0x5640ee0: 'drop_in_place::<ArcInner<Live>>', 0x64df4a0: '_rjem_sdallocx',
         pool.RESUME: '_Unwind_Resume'}


def extract(path, va, spin=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp)/p.name).symlink_to(p.resolve())
        objects = rep.readers.Objects(Path(tmp))
    obj, sym = pool.one_function(objects, pool.ROLES[pool.DROP] if spin else pool.OPEN[va][1])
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


def matches(va, code, source):
    body = bytes.fromhex(source['body'])
    if len(code) != len(body) or len(code) != pool.OPEN[va][0]-va:
        return False
    fields = source['relocations']
    if len(fields) != len(DEST[va]) or not bp.compare(body, code, fields)['relocation_qualified']:
        return False
    for r, addr in zip(fields, DEST[va], strict=True):
        off = r['offset']
        if struct.unpack_from('<i', code, off)[0] + va + off - r['addend'] != addr:
            return False
    return True


def bindings(image, va, source):
    for i, (r, addr) in enumerate(zip(source['relocations'], DEST[va], strict=True)):
        if addr in (MODE, LOC, VTABLE):
            kind = 2
        elif addr == 0x64df508:
            kind = 9
            require(image.imports[addr] == 'memcpy', 'import')
        elif addr in GOT:
            kind = 9
            require(image.relative[addr] == GOT[addr], 'GOT')
        else:
            kind = 4
            require(addr in image.fdes or addr == pool.RESUME, 'direct call')
        require(r['kind'] == kind and r['role'].startswith(ROLES[addr])
                and r['addend'] == (20 if r['offset'] in (410, 596) else -4), 'operand ' + str(i))
    if va == DROP:
        return {}
    data = source['data']
    pointers = {}
    for key, addr, expected in [('mode', MODE, [0x1568de0, None, None, None]),
                                ('603', VTABLE, [None, None, None, 0x1568980, 0x155fd80])]:
        for i, (value, target) in enumerate(zip(data[key]['words'], expected, strict=True)):
            slot = addr + i*8
            if target is None:
                require(slot not in image.moved and image.read(slot, 8) ==
                        struct.pack('<Q', value['value']), 'data word')
            else:
                require('role' in value and image.relative[slot] == target and target in image.fdes,
                        'data pointer')
                pointers[hex(slot)] = [value['role'], hex(target)]
    path, line, col = data['610']['location']
    require(image.relative[LOC] == 0x44e31f and
            image.read(LOC+8, 16, '.data.rel.ro') == struct.pack('<QII', len(path), line, col)
            and image.read(0x44e31f, len(path), '.rodata') == path.encode(), 'Once Location')
    return pointers


def check(image, cies, frames, va, source):
    end, prefix = pool.OPEN[va]
    require(source['role'].startswith(prefix) and 'Snapshot' in source['role'], 'function')
    for site in SITES[va]:
        require(image.read(site, 5, '.text') == b'\xe8'+struct.pack('<i', va-site-5), 'caller')
    frame, = [f for f in frames if f['start'] < end and f['end'] > va]
    fde_va, lsda_va, length = FRAMES[va]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (va, end, fde_va, lsda_va), 'FDE')
    native = rep.record(image.read(fde_va, 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28 and native[:4] == fde[:4]
            and native[12:17] == fde[12:17] and native[21:] == fde[21:]
            and image.read(lsda_va, length).hex() == source['lsda'], 'unwind')
    code = image.read(va, end-va, '.text')
    body = bytes.fromhex(source['body'])
    require(matches(va, code, source), 'body')
    pointers = bindings(image, va, source)
    comp = bp.compare(body, code, source['relocations'])
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not matches(va, bad, source), 'corruption')
    require(not matches(va, code[:-1], source) and not matches(va, code+b'\0', source), 'length')
    print(hex(va), comp['raw_equal_bytes'], '/', len(code), 'raw,', len(DEST[va]), 'fields,',
          comp['equal_non_relocation_bytes'], 'unmasked,', length, 'LSDA, rejected', len(code), 'flips + 2 lengths')
    return dict(start=va, end=end, callers=SITES[va], frame=frame, target_fde=native.hex(),
                target_sha256=bp.digest(code), source_sha256=bp.digest(body), source=source,
                comparison=comp, destinations=list(map(hex, DEST[va])), pointers=pointers,
                got={hex(k): hex(GOT[k]) for k in DEST[va] if k in GOT})


INFO = {BUILD: ('vendored-crates', 'Rayon 1.12.1 install closure building a greeting snapshot'),
        DROP: ('rust-core', 'drop_in_place of Rayon LockLatch snapshot job')}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix + '/bodies.bin', prefix + '/census.json'
    rows = []
    offset = 0
    for i, (va, row) in enumerate(zip(INFO, records, strict=True)):
        end = pool.OPEN[va][0]
        dep, label = INFO[va]
        require((row['start'], row['end']) == (va, end) and
                row['comparison']['relocation_qualified'], 'row')
        rows.append(dict(id=WINDOW_PREFIX + format(va, 'x'), component='node-runtime',
                         target='node115', dependency=dep, label=label,
                         source_kind='rustc 1.95.0 ThinLTO dependency rebuild',
                         boundary_basis='Direct call, complete FDE, object STT_FUNC, CFI and LSDA',
                         start=va, end=end, target_body_sha256=row['target_sha256'], evidence=report,
                         relocations=dict(path=report, pointer=['records', i, 'source', 'relocations']),
                         source=dict(path=binary, encoding='binary', offset=offset, length=end-va,
                                     body_sha256=row['source_sha256'])))
        offset += end-va
    return dict(windows=rows, evidence_sha256={binary: bodies_sha, report: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=6, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = rep.readers.Image()
    cies, frames = pool.counter.eh_frame_records(image.data)
    print(rep.readers.SHA)
    report, binary = HERE/'census.json', HERE/'bodies.bin'
    cases = {'single': BUILD, 'scalar': DROP, 'spin': DROP, 'other_builder': BUILD, 'other_drop': DROP}
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 6, 'separate builds')
        a, b, c, d, single, scalar = args.builds
        selected = [extract(a, BUILD), extract(b, DROP)]
        require(selected == [extract(c, BUILD), extract(d, DROP)], 'repeat')
        print('Both pairs of object exports agree')
        controls = dict(single=extract(single, BUILD), scalar=extract(scalar, DROP),
                        spin=extract(b, DROP, spin=True), other_builder=extract(b, BUILD),
                        other_drop=extract(a, DROP))
    else:
        require(not args.write, 'need builds')
        doc = json.loads(report.read_bytes())
        selected = [r['source'] for r in doc['records']]
        controls = doc['controls']
    records = [check(image, cies, frames, va, src) for va, src in zip(INFO, selected, strict=True)]
    negatives = {}
    for name, va in cases.items():
        other = controls[name]
        body = bytes.fromhex(other['body'])
        code = image.read(va, pool.OPEN[va][0]-va)
        require(not matches(va, code, other), 'control')
        if len(body) == len(code):
            comp = bp.compare(body, code, other['relocations'])
            diffs = comp['non_relocation_difference_offsets']
            require(len(diffs) == (9 if name == 'spin' else 258), 'control delta')
            negatives[name] = comp
            print(name, 'rejected', len(body), 'bytes,', len(diffs), 'unmasked differences')
        else:
            require(va == DROP and len(body) == 241, 'control size')
            negatives[name] = dict(source_length=len(body), target_length=len(code))
            print(name, 'rejected', len(body), 'vs', len(code))
    payload = json.dumps(dict(target_sha256=rep.readers.SHA, records=records,
                              controls=controls, negatives=negatives), indent=2)+'\n'
    bodies = b''.join(bytes.fromhex(s['body']) for s in selected)
    if args.write:
        report.write_text(payload, encoding="utf-8")
        binary.write_bytes(bodies)
    require(report.read_text(encoding="utf-8") == payload and binary.read_bytes() == bodies, 'export drift')


if __name__ == '__main__':
    main()
