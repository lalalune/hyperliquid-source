"""Static comparison of the #115 formatted map entries, from the repository root. MIT."""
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
WINDOW_PREFIX = 'node115-foundation-formatted-entry-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = HERE.parent / 'RE-001-node115-l1map-sampler'
TASK, WRITER = 0x4da5d60, 0x4da6ab0
CLEANUP = [(2, '.rodata.', 0x9171a2), (2, '.data.rel.ro.', 0x649cc08),
           (9, 'expect_failed', 0x64df770), (9, '_rjem_sdallocx', 0x64df4a0),
           (4, '_Unwind_Resume', 0x63f0a50)]
TARGETS = {
    TASK: (0x4da5f8a, 'task', [(0x5b298d0, 0x5b299d2, 0x5b299ba, 0x4dca370)], [
        (2, '.Lanon.', 0x459820), (2, 'Display', 0x5616320),
        (2, '.data.rel.ro.', 0x649cca0), (9, 'Step', 0x64eaaf8),
        (2, '.Lanon.', 0x440e47), (9, 'format_inner', 0x64df6e8),
        (2, 'LCPI', 0x458e48), (9, 'Observer3new', 0x64e1020),
        (9, '_rjem_sdallocx', 0x64df4a0), (9, 'memcpy', 0x64df508),
        (4, '12insert_entry', 0x51ef6f0), (9, 'memcpy', 0x64df508),
        (4, '10insert_mut', 0x57ebc00)] + CLEANUP),
    WRITER: (0x4da6c79, 'writer', [(0x514ef40, 0x514f91c, 0x514f907, 0x4dcb0d0),
                                  (0x57d4af0, 0x57d507e, 0x57d5069, 0x4dcb0d0)], [
        (9, 'Address', 0x64e5c08), (2, '.Lanon.', 0x44924b),
        (9, 'format_inner', 0x64df6e8), (9, 'Writer5daily', 0x64e0f98),
        (9, 'Writer6hourly', 0x64e0fa0), (9, '_rjem_sdallocx', 0x64df4a0),
        (4, '12insert_entry', 0x51f2020), (9, 'memcpy', 0x64df508),
        (4, '10insert_mut', 0x57ed390)] + CLEANUP),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   label='L1Map::Entry::or_insert_with ' + r['method'] + ' (layout witness)',
                   start=a, end=end, target_body_sha256=r['target_body_sha256'],
                   source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                               length=end-a, body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 FUNC section. Caller, CFI and relocation checks in census.py.',
                   evidence=doc)
        row['relocations'] = dict(path=doc, pointer=['records', i, 'relocations'])
        windows.append(row)
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def run(args):
    print(*(str(arg).replace(str(Path.cwd()) + '/', '') for arg in args), flush=True)
    subprocess.run(args, check=True)


def build(out):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Crelocation-model=pie',
            '-Clto=off', '-Ccodegen-units=1']
    args = []
    for path in [BASE / 'observer.rs', HERE / 'deps.rs']:
        lib = out / ('lib' + path.stem + '.rlib')
        run(rust + ['--crate-type=rlib', path, '-o', lib])
        args += ['--extern', path.stem + '=' + str(lib)]
    result = {}
    for a, (end, name, _, _) in TARGETS.items():
        src = HERE / (name + '.rs')
        obj = out / (name + '.o')
        run(rust + args + [src, '--crate-type=lib', '--emit=obj', '-o', obj])
        result[a] = find([ELFFile(io.BytesIO(obj.read_bytes()))], '14or_insert_with')
        if out.name == 'first':
            tests = out / (name + '-tests')
            run(rust + args + [src, '--test', '-o', tests])
            run([tests, '--test-threads=1'])
    return result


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


def extract(obj, sec, expected, read):
    table = obj.get_section_by_name('.symtab')
    rela = obj.get_section_by_name('.rela' + sec.name)
    fields, symbols = [], []
    for r, (kind, role, dest) in zip(rela.iter_relocations() if rela else [], expected, strict=True):
        s = table.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        if not (role in name and r['r_info_type'] == kind and r['r_addend'] == -4):
            raise AssertionError(name)
        literals = {0x459820: b'seq_task', 0x440e47: b'\xc0\x01/\xc0\x01/\xc0\0',
                    0x458e48: struct.pack('<d', 0.01), 0x9171a2: b'Out of bounds access',
                    0x44924b: b'\x12validator_latency/\xc0\0'}
        if dest in literals:
            i = s['st_value']
            value = literals[dest]
            if not (obj.get_section(s['st_shndx']).data()[i:i+len(value)] == value == read(dest, len(value))):
                raise AssertionError()
        if dest == 0x649cca0:
            section = obj.get_section(s['st_shndx'])
            if not (section.data()[8:16] == read(dest+8, 8) == struct.pack('<Q', 11)):
                raise AssertionError()
            ref, = obj.get_section_by_name('.rela' + section.name).iter_relocations()
            if not ((ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0)):
                raise AssertionError()
            string = table.get_symbol(ref['r_info_sym'])
            if not (obj.get_section(string['st_shndx']).data() == read(0x9172e7, 11) == b'begin_block'):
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
        if not (len(lsda) == {TASK: 24, WRITER: 20}[frame["start"]] and read(frame['lsda'], len(lsda)) == lsda):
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
    for path in [HERE / 'task.rs', HERE / 'writer.rs', HERE / 'deps.rs', BASE / 'observer.rs',
                 BASE / 'jem.rs', Path('src/node115-base/src/l1_map.rs')]:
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
    for slot, addr in [(0x64e5c08, 0x581fe40), (0x64e0ae0, 0x150d0c0),
                       (0x64e0b78, 0x5bb78a0), (0x64ec1a8, 0x5bb7fe0),
                       (0x64eaaf8, 0x44e99a0), (0x649cca0, 0x9172e7),
                       (0x64df6e8, 0x141e3a0), (0x64e0f98, 0x1546700),
                       (0x64e0fa0, 0x1546000), (0x64e1020, 0x1548bb0), (0x64df770, 0x1680bd0),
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
    if not (read(0x458e48, 8) == struct.pack('<d', 0.01)):
        raise AssertionError()
    if not (read(0x9171a2, 20) == b'Out of bounds access'):
        raise AssertionError()
    if not (read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'):
        raise AssertionError()
    if not (struct.unpack('<QII', read(0x649cc10, 16)) == (24, 64, 17)):
        raise AssertionError()
    print('factor 0.01, bounds message, entry.rs 64:17 and unwind PLT verified')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve().relative_to(Path.cwd())
        builds = [build(root / sub) for sub in ('first', 'second')]
    blob, rows = b'', []
    for a, (end, label, callers, roles) in TARGETS.items():
        frame = frames[a]
        if not (frame['end'] == end and frame['lsda']):
            raise AssertionError()
        if not (text['sh_addr'] <= a < end <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        for start, caller, lookup, lookup_dest in callers:
            if not (start <= lookup < caller < frames[start]['end']-4):
                raise AssertionError()
            calls = {i.address: i for i in decoder.disasm(read(start, caller+5-start), start)}
            for site, dest in [(lookup, lookup_dest), (caller, a)]:
                insn = calls[site]
                if not (insn.bytes[0] == 0xe8 and rel(insn.bytes, 1, site)+4 == dest):
                    raise AssertionError()
                print('caller', hex(start), hex(site), insn.bytes.hex(), '->', hex(dest))
        target = read(a, end-a)
        samples = []
        for build_result in builds:
            obj, sym, sec = build_result[a]
            fields, names = extract(obj, sec, roles, read)
            samples.append((sym.name, sec.data(), fields, names, unwind(obj, sym, frame, read)))
        if not (samples[0] == samples[1]):
            raise AssertionError()
        for name, (_, role, d) in zip(samples[0][3], roles, strict=True):
            if role in ('12insert_entry', '10insert_mut', 'Display'):
                helper = obj.get_section_by_name(name)
                print(role, hex(d), 'object size', helper.data_size, 'target size', frames[d]['end']-d)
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
        rows.append(dict(start=a, end=end, method=label, symbol=symbol, callers=callers, raw_equal=raw,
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
