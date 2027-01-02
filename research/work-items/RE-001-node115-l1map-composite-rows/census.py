"""RE-001. Static #115 L1Map comparison, from the repository root. MIT."""
import importlib.util
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
PRIOR = HERE.parent / 'RE-001-node115-l1map-formatted-entries/census.py'
spec = importlib.util.spec_from_file_location('formatted', PRIOR)
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
sha, run, rel, record = prior.sha, prior.run, prior.rel, prior.record
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-foundation-composite-rows-'
FREE, RESUME = 0x64df4a0, 0x63f0a50
# End, symbol fragment, row width, (caller start, E8), destinations in instruction order.
TARGETS = {
    0x4dac4b0: (0x4dac677, 'ChoiceAyj4', 48,
                [(0x597a950, 0x597ac3c), (0x59bde60, 0x59be01d), (0x59cd530, 0x59cd6e6)],
                [0x580b7b0, 0x53ed1d0, 0x5161980, FREE, 0x64e8530, RESUME, FREE, RESUME]),
    0x4dae800: (0x4dae9ab, 'Ranked', 24,
                [(0x597e160, 0x597e2ae), (0x59ab620, 0x59ab744), (0x59c3140, 0x59c328f)],
                [FREE, 0x516e000, 0x5806d00, 0x53ec110, 0x64e8478, FREE, RESUME]),
    0x4dae9b0: (0x4daeb6b, 'ChoiceAyj5', 56,
                [(0x5982e40, 0x59830dd), (0x59bd9d0, 0x59bdb4f), (0x59bdc30, 0x59bdd89)],
                [0x580b510, 0x53ebb10, 0x5168170, FREE, 0x64e8560, RESUME, FREE, RESUME]),
    0x4dafb10: (0x4dafd06, 'Composite', 104,
                [(0x598f290, 0x598f584), (0x59adc60, 0x59ade87), (0x59c04f0, 0x59c073a)],
                [0x580a110, 0x53f08e0, FREE, 0x5161fd0, 0x64e85e8, RESUME, FREE, RESUME]),
    0x4dafd10: (0x4dafecc, 'Wide', 64,
                [(0x596a310, 0x596a61d), (0x5993370, 0x5993557), (0x5998880, 0x5998ac7)],
                [FREE, 0x516be10, 0x5809b90, 0x53e9410, 0x64e8470, FREE, RESUME]),
    0x4db0de0: (0x4db0fb2, 'Account', 48,
                [(0x5991450, 0x59915d3), (0x59a1ef0, 0x59a2060), (0x59c3750, 0x59c38ef)],
                [FREE, 0x516c460, 0x5802900, 0x53ebfa0, 0x64e8590, FREE, RESUME]),
}
GUARD = {0x580a110: 0x57bed70, 0x580b7b0: 0x57be790, 0x5806d00: 0x57bda70, 0x580b510: 0x57c08b0,
         0x5809b90: 0x57bd6f0, 0x5802900: 0x57be1c0}
SLOTS = {0x64e85e8: 0x36e6c90, 0x64df588: 0x635a7a0, 0x64df498: 0x141e264, FREE: 0x635de30, 0x64efa28: 0x5cad7b0, 0x64e8530: 0x36f4bf0,
         0x64e8478: 0x36f8a00, 0x64e8560: 0x36fc3f0, 0x64e8470: 0x3702b10,
         0x64e8590: 0x37026a0}
TWINS = {0x4dac4b0: 0x3cbf480, 0x4dae800: 0x3cc0730}


def build(out):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    cfg = ['--cfg', 'raw_bytes'] if out.name == 'control' else []
    run(rust + cfg + ['--crate-type=lib', '-Clinker-plugin-lto', HERE / 'rows.rs'])
    run(rust + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', HERE / 'driver.rs'])
    if out.name == 'first':
        run(rust + ['--test', HERE / 'rows.rs'])
        run([out / 'rows', '--test-threads=1'])
    result = {}
    for path in sorted(out.glob('driver.rows.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                raise AssertionError()
            if not (sym.name not in result):
                raise AssertionError()
            result[sym.name] = (obj, sym, sec)
    return result


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        row = dict(id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
                   label='L1Map::from_unique_rows ' + r['method'] + ' (layout witness)',
                   start=a, end=end, target_body_sha256=r['target_body_sha256'],
                   source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                               length=end-a, body_sha256=r['source_body_sha256']),
                   source_kind='first-party clean-room rebuild',
                   boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 FUNC section. Caller, CFI and relocation checks in census.py.',
                   evidence=doc)
        row['relocations'] = dict(path=doc, pointer=['records', i, 'relocations'])
        windows.append(row)
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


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
        size = 32 if frame['start'] in (0x4dac4b0, 0x4dae9b0, 0x4dafb10) else 28
        if frame['start'] in GUARD:
            size = 20
        if not (len(lsda) == size and read(frame['lsda'], size) == lsda):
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


def compare(build, addr, read, frames, decoder):
    end, key, width, callers, dests = TARGETS[addr]
    (obj, sym, sec), = [v for k, v in build.items() if '16from_unique_rows' in k and key in k]
    code = sec.data()
    target = read(addr, end-addr)
    frame = frames[addr]
    if not (frame['end'] == end and frame['lsda']):
        raise AssertionError()
    if not (len(code) == end-addr):
        raise AssertionError()
    cfi = unwind(obj, sym, frame, read)
    for start, site in callers:
        if not (start <= site <= frames[start]['end']-5):
            raise AssertionError()
        ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
        if not (ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == addr):
            raise AssertionError()
        print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(addr))
    roles = (['shrink_to', 'insertion_sort_shift_left', 'from_iter', '_rjem_sdallocx',
              'driftsort_main', '_Unwind_Resume', '_rjem_sdallocx', '_Unwind_Resume']
             if key.startswith('Choice') else
             ['_rjem_sdallocx', 'from_iter', 'shrink_to', 'insertion_sort_shift_left',
              'driftsort_main', '_rjem_sdallocx', '_Unwind_Resume'])
    if key == 'Composite':
        roles = ['shrink_to', 'insertion_sort_shift_left', '_rjem_sdallocx', 'from_iter',
                 'driftsort_main', '_Unwind_Resume', '_rjem_sdallocx', '_Unwind_Resume']
    expected = [(9 if d in SLOTS else 4, role, d) for role, d in zip(roles, dests, strict=True)]
    fields, names = prior.extract(obj, sec, expected, read)
    calls = [i for i in decoder.disasm(target, addr) if i.mnemonic == 'call']
    helpers = []
    for f, name, d, role, ins in zip(fields, names, dests, roles, calls, strict=True):
        if not (ins.address + ins.size - addr - 4 == f['offset']):
            raise AssertionError()
        if not (ins.bytes[:-4] == (b'\xff\x15' if f['kind'] == 9 else b'\xe8')):
            raise AssertionError()
        print(hex(f['offset']), role, '->', hex(d))
        if d in (FREE, RESUME):
            continue
        va = SLOTS.get(d, d)
        helper_obj, _, helper_sec = build[name]
        helper = helper_sec.data()
        size = frames[va]['end']-va
        original = read(va, size)
        raw = sum(x == y for x, y in zip(helper, original)) if len(helper) == size else None
        extra = {}
        if role == 'insertion_sort_shift_left' and key == 'Composite':
            if not (len(helper) == size == 708 and raw == 274):
                raise AssertionError()
            masks, _ = prior.extract(helper_obj, helper_sec, [(9, 'memcmp', 0x64dfb50)]*2, read)
            if not ([f['offset'] for f in masks] == [0x101, 0x22c]):
                raise AssertionError()
            if not (all(rel(original, off, va)+4 == 0x64dfb50 for off in [0x102, 0x22c])):
                raise AssertionError()
            extra = dict(source_memcmp=[0x101, 0x22c], target_memcmp=[0x102, 0x22c],
                         first_difference=next(i for i, (a, b) in enumerate(zip(helper, original)) if a != b))
        elif role == 'insertion_sort_shift_left':
            offsets = {'Account': [0x5a]}.get(key, [])
            bindings = [(9, 'memcmp', 0x64dfb50)] * len(offsets)
            masks, _ = prior.extract(helper_obj, helper_sec, bindings, read)
            if not (prior.equal(va, original, helper, masks, [d for _, _, d in bindings])):
                raise AssertionError()
            if bindings:
                if not ([m['offset'] for m in masks] == offsets):
                    raise AssertionError()
                if not (not prior.equal(va, original, helper, masks, [0x64dfb58] * len(offsets))):
                    raise AssertionError()
            print('  insertion sort checked, memcmp fields', len(bindings))
        if role == 'shrink_to':
            if not (GUARD[va] in frames):
                raise AssertionError()
            edges = [(9, 'memcpy', 0x64df508), (9, 'memcpy', 0x64df508),
                     (9, 'memmove', 0x64df568), (9, '_rjem_realloc', 0x64df588),
                     (9, 'handle_error', 0x64df498), (9, '_rjem_sdallocx', FREE),
                     (4, '5Guard', GUARD[va]), (4, '_Unwind_Resume', RESUME)]
            masks, symbols = prior.extract(helper_obj, helper_sec, edges, read)
            slots = [v for _, _, v in edges]
            if not (prior.equal(va, original, helper, masks, slots)):
                raise AssertionError()
            slots[3], slots[5] = slots[5], slots[3]
            if not (not prior.equal(va, original, helper, masks, slots)):
                raise AssertionError()
            extra = dict(edges=edges, fields=masks, symbols=symbols,
                         unwind=unwind(helper_obj, build[name][1], frames[va], read))
        helpers.append(dict(**extra, role=role, start=va, length=size, source_length=len(helper),
                            source_sha256=sha(helper), target_sha256=sha(original), raw_equal=raw))
        print('  helper', hex(va), 'source/target', len(helper), size, 'raw', raw)
    equal = prior.equal
    if not (equal(addr, target, code, fields, dests)):
        raise AssertionError()
    if not (not equal(addr, target[:-1], code, fields, dests)):
        raise AssertionError()
    if not (not equal(addr, target+b'\0', code, fields, dests)):
        raise AssertionError()
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not equal(addr, bad, code, fields, dests)):
            raise AssertionError()
    if addr in TWINS:
        twin = TWINS[addr]
        if not (frames[twin]['end']-twin == len(code)):
            raise AssertionError()
        other = read(twin, len(code))
        other_dests = [rel(other, f['offset'], twin)+4 for f in fields]
        if not (equal(twin, other, code, fields, other_dests)):
            raise AssertionError()
        if not (not equal(twin, other, code, fields, dests)):
            raise AssertionError()
        print('excluded', hex(twin), 'different destinations', [hex(d) for d in other_dests])
    raw = sum(x == y for x, y in zip(target, code))
    print(hex(addr), key, 'raw', raw, '/', len(code), 'outside fields equal',
          len(code)-4*len(fields), 'rejected short, long and', len(code), 'bit flips')
    return code, dict(start=addr, end=end, method=f'{key} {width}-byte row', symbol=sym.name,
                      callers=callers, raw_equal=raw, source_body_sha256=sha(code),
                      target_body_sha256=sha(target), relocations=fields, destinations=dests,
                      symbols=names, frame=frame, unwind=cfi, helpers=helpers)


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
    run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    dyn = {r['r_offset']: r for sec in ('.rela.dyn', '.rela.plt')
           for r in elf.get_section_by_name(sec).iter_relocations()}
    for slot, addr in SLOTS.items():
        r = dyn[slot]
        if not (r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(addr))
    for slot, name in [(0x64dfb50, 'memcmp'), (0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
        r = dyn[slot]
        if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
    stub = read(RESUME, 6)
    if not (stub[:2] == b'\xff\x25' and rel(stub, 2, RESUME)+4 == 0x64ee178):
        raise AssertionError()
    r = dyn[0x64ee178]
    if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    blob, rows = b'', []
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        builds = [build(Path(tmp) / sub) for sub in ('first', 'second')]
        control = build(Path(tmp) / 'control')
        for addr, (end, key, *_) in TARGETS.items():
            if not (text['sh_addr'] <= addr < end <= text['sh_addr'] + text.data_size):
                raise AssertionError()
            first, second = [compare(b, addr, read, frames, decoder) for b in builds]
            if not (first == second):
                raise AssertionError()
            code, row = first
            if key.startswith('Choice'):
                # Both unconstrained byte fields match the parent. The sort distinguishes them.
                obj, _, sec = control[row['symbol']]
                if not (sec.data() == code):
                    raise AssertionError()
                helper, = [n for n in row['symbols'] if 'insertion_sort_shift_left' in n]
                negative = control[helper][2].data()
                if not (len(negative) == (475 if key == 'ChoiceAyj4' else 533)):
                    raise AssertionError()
                if not (negative != builds[0][helper][2].data()):
                    raise AssertionError()
                row['raw_byte_control'] = dict(sort_length=len(negative), sort_sha256=sha(negative))
                print(key, 'u8 control: parent identical, insertion sort length', len(negative))
            rows.append(dict(row, source_offset=len(blob)))
            blob += code
    print('two builds agree', len(rows), 'windows', sum(r['raw_equal'] for r in rows),
          '/', len(blob), 'raw, fields', sum(len(r['relocations']) for r in rows))
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
