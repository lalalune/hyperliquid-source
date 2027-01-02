"""Static comparison of the #115 sample map, from the repository root. MIT."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
WINDOW_PREFIX = 'node115-foundation-sampler-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LAZY, ENTRY, SEARCH = 0x4da64e0, 0x4dcca20, 0x4d38c10
TARGETS = {
    LAZY: (0x4da66d9, '14or_insert_with', 0x57e7624, [
        (2, 'LCPI', 0x4592b0), (9, 'Observer3new', 0x64e1020), (9, 'memcpy', 0x64df508),
        (4, '10insert_mut', 0x57e9ce0), (4, '12insert_entry', 0x51f16c0),
        (2, '.rodata.', 0x9171a2), (2, '.data.rel.ro.', 0x649cc08), (9, 'expect_failed', 0x64df770)]),
    ENTRY: (0x4dccbb2, 'L1Map$LT$K$C$V$GT$5entry', 0x57e75f4, [
        (4, '16binary_search_by', 0x57f7350), (4, '9from_iter', 0x5154930),
        (4, 'BTreeMap', 0x5245be0), (4, 'VecDeque', 0x585d9b0), (9, '_rjem_sdallocx', 0x64df4a0),
        (4, '11search_tree', SEARCH), (9, '_rjem_sdallocx', 0x64df4a0),
        (4, '_Unwind_Resume', 0x63f0a50)]),
    SEARCH: (0x4d38e67, '11search_tree', 0x4dccb1c, []),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   label='Latency sample map ' + r['method'] + ' (layout witness)',
                   start=a, end=end, target_body_sha256=r['target_body_sha256'],
                   source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                               length=end-a, body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 FUNC section. Caller, CFI and relocation checks in census.py.',
                   evidence=doc)
        if a == SEARCH:
            row.update(dependency='rust-alloc', source_kind='sysroot-crate rebuild')
        else:
            row['relocations'] = dict(path=doc, pointer=['records', i, 'relocations'])
        windows.append(row)
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def run(args):
    print(*(str(arg).replace(str(Path.cwd()) + '/', '') for arg in args), flush=True)
    subprocess.run(args, check=True)


def build(out, flat=False):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on']
    rlib = out / 'libobserver.rlib'
    run(rust + ['--crate-type=rlib', HERE / 'observer.rs', '-o', rlib])
    main = rust + ['--extern', 'observer=' + str(rlib), HERE / 'sampler.rs']
    if not flat:
        run(main + ['--crate-type=lib', '--emit=obj', '-Crelocation-model=pie', '-Clto=off',
                    '-Ccodegen-units=1', '-o', out / 'lazy.o'])
    run(main + ['--cfg', 'lookup', '--crate-type=cdylib', '-Clto=thin', '-Ccodegen-units=16',
                '-Csave-temps', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--out-dir', out]
        + (['--cfg', 'flat'] if flat else []))
    if out.name == 'first':
        run(main + ['--test', '-o', out / 'tests'])
        run([out / 'tests', '--test-threads=1'])
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(out.glob('sampler.sampler.*.rcgu.o'))]


def find(objects, needle):
    matches = []
    for obj in objects:
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if needle in sym.name and sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                sec = obj.get_section(sym['st_shndx'])
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
                matches.append((obj, sym, sec))
    match, = matches
    return match


def extract(obj, sec, expected):
    table = obj.get_section_by_name('.symtab')
    rela = obj.get_section_by_name('.rela' + sec.name)
    fields, symbols = [], []
    for r, (kind, role, dest) in zip(rela.iter_relocations() if rela else [], expected, strict=True):
        s = table.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        if not (role in name and r['r_info_type'] == kind and r['r_addend'] == -4):
            raise AssertionError(name)
        if role == 'LCPI':
            i = s['st_value']
            if not (obj.get_section(s['st_shndx']).data()[i:i+8] == struct.pack('<d', 1.0)):
                raise AssertionError()
        if role == '.rodata.':
            if not (obj.get_section(s['st_shndx']).data() == b'Out of bounds access'):
                raise AssertionError()
        if role in ('BTreeMap', 'VecDeque'):
            if not ('4drop' in name):
                raise AssertionError()
        fields.append(dict(offset=r['r_offset'], kind=kind, width=4, addend=-4))
        symbols.append(name)
    return fields, symbols


def record(data, off):
    return data[off:off+4+struct.unpack_from('<I', data, off)[0]]


def rel(data, offset, start):
    return start + offset + struct.unpack_from('<i', data, offset)[0]


def unwind(obj, sym, frame, read):
    data = obj.get_section_by_name('.eh_frame').data()
    table = obj.get_section_by_name('.symtab')
    refs = {r['r_offset']: table.get_symbol(r['r_info_sym'])
            for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}
    loc, = [off for off, s in refs.items() if s['st_shndx'] == sym['st_shndx']]
    src = record(data, loc-8)
    co = loc-4-struct.unpack_from('<I', src, 4)[0]
    cie = record(data, co)
    tc = record(read(frame['cie'], 64), 0)
    dest = record(read(frame['fde'], 256), 0)
    if not (rel(dest, 8, frame['fde']) == frame['start']):
        raise AssertionError()
    if not (dest[12:17] == src[12:17]):
        raise AssertionError()
    lsda = b''
    if frame['lsda']:
        if not (refs[co+19].name == 'DW.ref.rust_eh_personality'):
            raise AssertionError()
        if not (rel(tc, 19, frame['cie']) == 0x64efa28):
            raise AssertionError()
        if not (tc[:19] == cie[:19] and tc[23:] == cie[23:]):
            raise AssertionError()
        if not (src[16] == 4 and rel(dest, 17, frame['fde']) == frame['lsda']):
            raise AssertionError()
        section = obj.get_section(refs[loc+9]['st_shndx'])
        if not (section.name == '.gcc_except_table.' + sym.name):
            raise AssertionError()
        lsda = section.data()
        if not (len(lsda) == 28 and read(frame['lsda'], len(lsda)) == lsda):
            raise AssertionError()
        pos = 21
    else:
        if not (tc == cie and src[16] == 0):
            raise AssertionError()
        pos = 17
    # Only trailing DW_CFA_nop alignment can vary between object and link.
    n = min(len(src), len(dest))
    if not (src[pos:n] == dest[pos:n] and not any(src[n:] + dest[n:])):
        raise AssertionError()
    print('CFI equal, FDE lengths', len(src), len(dest), 'LSDA', lsda.hex() or 'absent')
    return dict(source_fde=src.hex(), target_fde=dest.hex(), source_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex())


def equal(a, target, code, fields, dests):
    if len(target) != len(code):
        return False
    pos = 0
    for f, d in zip(fields, dests, strict=True):
        off = f['offset']
        if not pos <= off <= len(code)-4 or code[pos:off] != target[pos:off]:
            return False
        if code[off:off+4] != bytes(4) or rel(target, off, a)+4 != d:
            return False
        pos = off + 4
    return target[pos:] == code[pos:]


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    for path in [HERE / f for f in ('sampler.rs', 'observer.rs', 'jem.rs')] + [Path('src/node115-base/src/l1_map.rs')]:
        print(path, sha(path.read_bytes()))
    run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    dyn = {r['r_offset']: r for sec in ('.rela.dyn', '.rela.plt')
           for r in elf.get_section_by_name(sec).iter_relocations()}
    for slot, addr in [(0x64e1020, 0x1548bb0), (0x64df770, 0x1680bd0),
                       (0x64df4a0, 0x635de30), (0x64efa28, 0x5cad7b0), (0x649cc08, 0x4402cd)]:
        r = dyn[slot]
        if not (r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(addr))
    for slot, kind, name in [(0x64df508, 6, 'memcpy'), (0x64ee178, 7, '_Unwind_Resume')]:
        r = dyn[slot]
        if not (r['r_info_type'] == kind and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
        print(hex(slot), name)
    stub = read(0x63f0a50, 6)
    if not (stub[:2] == b'\xff\x25' and rel(stub, 2, 0x63f0a50)+4 == 0x64ee178):
        raise AssertionError()
    if not (read(0x4592b0, 8) == struct.pack('<d', 1.0)):
        raise AssertionError()
    if not (read(0x9171a2, 20) == b'Out of bounds access'):
        raise AssertionError()
    if not (read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'):
        raise AssertionError()
    if not (struct.unpack('<QII', read(0x649cc10, 16)) == (24, 64, 17)):
        raise AssertionError()
    print('factor 1.0, bounds message, entry.rs 64:17 and unwind PLT verified')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve().relative_to(Path.cwd())
        flat = build(root / 'flat', True)
        size = find(flat, '11search_tree')[2].data_size
        print('negative flat key search_tree', size, 'vs', 599)
        if not (size != 599):
            raise AssertionError()
        builds = []
        for sub in ('first', 'second'):
            objs = build(root / sub)
            lazy = ELFFile(io.BytesIO((root / sub / 'lazy.o').read_bytes()))
            builds.append({a: find([lazy] if a == LAZY else objs, spec[1]) for a, spec in TARGETS.items()})
    blob, rows = b'', []
    for a, (end, needle, caller, roles) in TARGETS.items():
        frame = frames[a]
        if not (frame['end'] == end and bool(frame['lsda']) == (a == ENTRY)):
            raise AssertionError()
        if not (text['sh_addr'] <= a < end <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        parent = frames[ENTRY if a == SEARCH else 0x57e73d0]
        start = parent['start']
        if not (start <= caller < parent['end']-4):
            raise AssertionError()
        call = list(decoder.disasm(read(start, caller+5-start), start))[-1]
        if not (call.address == caller and call.bytes[0] == 0xe8 and rel(call.bytes, 1, caller)+4 == a):
            raise AssertionError()
        print('caller', hex(start), hex(caller), call.bytes.hex(), '->', hex(a), hex(end), 'FDE', hex(frame['fde']))
        target = read(a, end-a)
        samples = []
        for build_result in builds:
            obj, sym, sec = build_result[a]
            fields, names = extract(obj, sec, roles)
            if a == ENTRY:
                if not (names[5] == build_result[SEARCH][1].name):
                    raise AssertionError()
            samples.append((sym.name, sec.data(), fields, names, unwind(obj, sym, frame, read)))
        if not (samples[0] == samples[1]):
            raise AssertionError()
        if a == ENTRY:
            # Collect full helper sizes using the exact names referenced by this CGU.
            for i in [0, 1, 2, 3, 5]:
                name = samples[0][3][i]
                helper = find(objs, name)[2]
                d = roles[i][2]
                print('lookup helper', hex(d), 'object size', helper.data_size,
                      'target size', frames[d]['end']-d)
        elif a == LAZY:
            for i in (3, 4):
                sec = builds[0][a][0].get_section_by_name(samples[0][3][i])
                print('insertion helper', hex(roles[i][2]), 'object size', sec.data_size)
        symbol, code, fields, names, cfi = samples[0]
        dests = [d for _, _, d in roles]
        if not (equal(a, target, code, fields, dests)):
            raise AssertionError()
        for bad in [target[:-1], target+b'\x00']:
            if not (not equal(a, bad, code, fields, dests)):
                raise AssertionError()
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not equal(a, bad, code, fields, dests)):
                raise AssertionError()
        for f, d, name in zip(fields, dests, names):
            detail = ''
            if f['kind'] == 4 and d != 0x63f0a50:
                detail = 'target size ' + str(frames[d]['end']-d)
            print(hex(f['offset']), name, '->', hex(d), detail or 'slot/data/PLT')
        raw = sum(x == y for x, y in zip(target, code))
        print('two builds agree', sha(code), 'raw', raw, '/', len(code), 'outside fields equal',
              len(code)-4*len(fields), 'rejected short, long and', len(code), 'bit flips')
        method = {LAZY: 'Entry::or_insert_with', ENTRY: 'L1Map::entry', SEARCH: 'BTreeMap search_tree'}[a]
        rows.append(dict(start=a, end=end, method=method, symbol=symbol, caller=caller, raw_equal=raw,
                         source_offset=len(blob), source_body_sha256=sha(code), target_body_sha256=sha(target),
                         relocations=fields, destinations=dests, symbols=names, frame=frame, unwind=cfi))
        blob += code
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
