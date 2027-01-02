"""Static comparison of the #115 byte update, from the repository root. MIT."""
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
WINDOW_PREFIX = 'node115-foundation-byte-put-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = HERE.parent / 'RE-001-node115-l1map-sampler'
MAP = HERE.parent / 'RE-001-node115-foundation-l1map-insert-inlined'
BOUNDS = [(2, 'anon.', 0x7c624d), (2, 'anon.', 0x647dc88), (9, 'expect_failed', 0x64df770)]
RESUME = (4, '_Unwind_Resume', 0x63f0a50)
TARGETS = {
    0x3cd8900: (0x3cd8d2c, 'discard previous value, u64 key and byte value',
                [(0x2c53550, 0x2c5367f), (0x3c497c0, 0x3c499aa),
                 (0x55c46c0, 0x55c47ef), (0x55c49c0, 0x55c4aef)],
                [(4, 'SpecFromIter', 0x3daa110), (4, 'dying_next', 0x3907b70),
                 (4, 'binary_search_by', 0x4556d70), (4, 'FromIterator', 0x38845e0),
                 (4, '10insert_mut', 0x4548df0), (9, '_rjem_sdallocx', 0x64df4a0),
                 (4, 'dying_next', 0x3907b70), (4, '12insert_entry', 0x3706800)]
                + BOUNDS + [RESUME, RESUME]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   label='L1Map::put ' + r['method'] + ' (layout witness)',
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
            '-Copt-level=3', '-Coverflow-checks=on', '--crate-name', 'discard',
            '--remap-path-prefix', str(HERE / '..' / MAP.name) + '=base', HERE / 'discard.rs']
    run(rust + ['-Clto=thin', '-Ccodegen-units=256', '--crate-type=cdylib', '-Csave-temps', '--out-dir', out])
    if out.name == 'first':
        tests = out / 'insert-tests'
        run(rust + ['--test', '-o', tests])
        run([tests, '--test-threads=1'])
    functions, definitions = {}, {}
    for path in sorted(out.glob('discard.discard.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or not isinstance(sym['st_shndx'], int):
                continue
            sec = obj.get_section(sym['st_shndx'])
            definitions[sym.name] = obj, sym, sec
    for caller in ['update', 'flag']:
        obj, _, wrapper = definitions[caller]
        edge, = obj.get_section_by_name('.rela' + wrapper.name).iter_relocations()
        if not (edge['r_info_type'] == 4 and edge['r_addend'] == -4):
            raise AssertionError()
        name = obj.get_section_by_name('.symtab').get_symbol(edge['r_info_sym']).name
        if not ('L1Map' in name and '3put17' in name):
            raise AssertionError()
        unit, sym, body = definitions[name]
        if not (sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0):
            raise AssertionError()
        if not (body.data_size == sym['st_size'] == 1068):
            raise AssertionError()
        functions[caller] = unit, sym, body
    if not (functions['flag'][1].name != functions['update'][1].name):
        raise AssertionError()
    return functions, definitions


def extract(obj, sec, expected, read, definitions):
    table = obj.get_section_by_name('.symtab')
    rela = obj.get_section_by_name('.rela' + sec.name)
    fields, symbols = [], []
    for r, (kind, role, dest) in zip(rela.iter_relocations() if rela else [], expected, strict=True):
        s = table.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        if not (role in name and r['r_info_type'] == kind and r['r_addend'] == -4):
            raise AssertionError(name)
        if kind == 2:
            unit, literal, section = definitions[name]
            if not (literal['st_value'] == 0):
                raise AssertionError()
            if dest == 0x7c624d:
                if not (section.data() == read(dest, 20) == b'Out of bounds access'):
                    raise AssertionError()
            else:
                if not (dest == 0x647dc88):
                    raise AssertionError()
                if not (section.data()[8:] == read(dest+8, 16) == struct.pack('<QII', 24, 64, 17)):
                    raise AssertionError()
                ref, = unit.get_section_by_name('.rela' + section.name).iter_relocations()
                if not ((ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0)):
                    raise AssertionError()
                path = unit.get_section_by_name('.symtab').get_symbol(ref['r_info_sym'])
                if not (unit.get_section(path['st_shndx']).data()[path['st_value']:path['st_value']+24] == read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'):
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
        if not (len(lsda) == 36 and read(frame['lsda'], len(lsda)) == lsda):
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
    for path in [HERE / 'discard.rs', BASE / 'jem.rs', MAP / 'src/l1_map/mod.rs', MAP / 'src/l1_map/entry.rs']:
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
    for slot, addr in [(0x64df770, 0x1680bd0), (0x64df4a0, 0x635de30),
                       (0x64efa28, 0x5cad7b0), (0x647dc88, 0x4402cd)]:
        r = dyn[slot]
        if not (r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(addr))
    for slot, kind, name in [(0x64ee178, 7, '_Unwind_Resume')]:
        r = dyn[slot]
        if not (r['r_info_type'] == kind and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
        print(hex(slot), name)
    stub = read(0x63f0a50, 6)
    if not (stub[:2] == b'\xff\x25' and rel(stub, 2, 0x63f0a50)+4 == 0x64ee178):
        raise AssertionError()
    print('unwind PLT verified')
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
        for start, site in callers:
            if not (start <= site < frames[start]['end']-4):
                raise AssertionError()
            calls = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}
            setup = list(calls.values())[-2]
            if not (setup.address + setup.size == site):
                raise AssertionError()
            if site == 0x3c499aa:
                if not ((setup.mnemonic, setup.op_str) == ('xor', 'edx, edx')):
                    raise AssertionError()
            else:
                if not ((setup.mnemonic, setup.op_str) == ('mov', 'edx, 1')):
                    raise AssertionError()
            print('byte argument', hex(setup.address), setup.bytes.hex(), setup.mnemonic, setup.op_str)
            insn = calls[site]
            if not (insn.bytes[0] == 0xe8 and rel(insn.bytes, 1, site)+4 == a):
                raise AssertionError()
            print('caller', hex(start), hex(site), insn.bytes.hex(), '->', hex(a))
        target = read(a, end-a)
        samples = []
        for build_result, definitions in builds:
            pair = []
            for wrapper in ['update', 'flag']:
                obj, sym, sec = build_result[wrapper]
                fields, names = extract(obj, sec, roles, read, definitions)
                print(wrapper, sym.name, sha(sec.data()))
                pair.append((sym.name, sec.data(), fields, names, unwind(obj, sym, frame, read)))
            if not (pair[0][1:3] == pair[1][1:3]):
                raise AssertionError()
            samples.append(pair)
        if not (samples[0] == samples[1]):
            raise AssertionError()
        samples = [pair[0] for pair in samples]
        for name, (kind, role, d) in zip(samples[0][3], roles, strict=True):
            if kind == 4 and d != 0x63f0a50:
                helper = definitions[name][2]
                print(role, hex(d), 'object size', helper.data_size, 'target size', frames[d]['end']-d)
        symbol, code, fields, names, cfi = samples[0]
        dests = [d for _, _, d in roles]
        if not (equal(a, target, code, fields, dests)):
            raise AssertionError()
        if not (not equal(a+1, target, code, fields, dests)):
            raise AssertionError()
        swapped = dests.copy()
        swapped[0], swapped[3] = swapped[3], swapped[0]
        if not (not equal(a, target, code, fields, swapped)):
            raise AssertionError()
        print('shift and swapped from_iter bindings rejected')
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
