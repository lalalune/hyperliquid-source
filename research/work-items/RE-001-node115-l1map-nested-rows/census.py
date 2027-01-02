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
WINDOW_PREFIX = 'node115-foundation-nested-rows-'
FREE, RESUME = 0x64df4a0, 0x63f0a50


ROOT = 0x4dbddf0
TARGETS = [ROOT]
CALLERS = [(0x596bd50, 0x596c09b), (0x59b35f0, 0x59b389d), (0x59c6610, 0x59c68a0)]
PANIC = 0x64df4c0
COPY, MOVE = 0x64df508, 0x64df568
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e8568: 0x36e3880,
         0x64df588: 0x635a7a0, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0}
# Complete object extent, LSDA size, destinations in relocation order.
MATCHES = {
    ROOT: (560, 64, [0x5801b10, 0x53ec4b0, 0x5b50710, FREE, 0x51666d0, 0x64e8568,
                     FREE, RESUME, 0x4df28d0, PANIC, 0x4df3a80, RESUME, PANIC]),
    0x5801b10: (393, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57bcf60, RESUME]),
    0x57bcf60: (163, 0, [MOVE, COPY]),
    0x5b50710: (215, 36, [FREE, 0x5250060, 0x585b2c0, FREE, 0x5b17f00, RESUME, PANIC]),
    0x585b2c0: (262, 48, [0x57dbb30]*3 + [PANIC, 0x57dbb30, 0x57e12a0, RESUME, PANIC, PANIC]),
    0x57e12a0: (100, 24, [0x57dbb30, 0x57dbb30, RESUME, PANIC]),
    0x4df28d0: (100, 12, [0x5b50710, FREE, FREE, RESUME]),
    0x4df3a80: (217, 32, [0x57de3e0, 0x57de3e0, FREE, 0x57de3e0, FREE, RESUME, PANIC]),
    0x57de3e0: (199, 36, [FREE, 0x5250060, 0x585b2c0, FREE, 0x57dd750, RESUME, PANIC]),
}
for twin in (0x5b17f00, 0x57dd750):
    MATCHES[twin] = (115, 16, [0x5250060, 0x585b2c0, FREE, FREE, RESUME])
ROLES = {
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume',
    COPY: 'memcpy', MOVE: 'memmove', 0x64df588: '_rjem_realloc', 0x64df498: 'handle_error',
    0x5801b10: 'shrink_to', 0x57bcf60: '5Guard', 0x53ec4b0: 'insertion_sort_shift_left',
    0x51666d0: 'from_iter', 0x64e8568: 'driftsort_main', 0x5b50710: '4Drop4drop',
    0x5250060: '8BTreeMap', 0x585b2c0: '8VecDeque', 0x4df28d0: '3vec3Vec',
    0x4df3a80: '8VecDeque', 0x57de3e0: 'drop_in_placeS', 0x57dbb30: 'drop_in_placeT',
    0x57e12a0: 'drop_in_place', 0x5b17f00: 'drop_in_placeT', 0x57dd750: 'drop_in_placeT',
}
DRIVER = HERE.parent / 'RE-001-node115-l1map-composite-rows/driver.rs'


def build(out):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    run(rust + ['--crate-type=lib', '-Clinker-plugin-lto', HERE / 'rows.rs'])
    run(rust + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', DRIVER])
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
            result.setdefault(sym.name, []).append((obj, sym, sec))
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
    if not (bool(frame['lsda']) == bool(MATCHES[frame['start']][1])):
        raise AssertionError()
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
        size = MATCHES[frame['start']][1]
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

def trace(objects, frames, read, decoder, text):
    root, = [name for name in objects if '16from_unique_rows' in name]
    root_body, = objects[root]
    bindings = {ROOT: root_body}
    rows = {}
    for start, site in CALLERS:
        if not (start <= site <= frames[start]['end'] - 5):
            raise AssertionError()
        ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
        if not (ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == ROOT):
            raise AssertionError()
        print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(ROOT))

    def visit(addr):
        if addr in rows:
            return
        obj, sym, sec = bindings[addr]
        name = sym.name
        code = sec.data()
        frame = frames[addr]
        end = frame['end']
        if not (text['sh_addr'] <= addr < end <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        target = read(addr, end-addr)
        raw = sum(a == b for a, b in zip(code, target)) if len(code) == len(target) else None
        row = dict(start=addr, end=end, frame=frame, symbol=name, source_length=len(code),
                   source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw)
        rows[addr] = row
        print(hex(addr), 'source/target', len(code), len(target), 'raw', raw)
        if addr not in MATCHES:
            if not (len(code) != len(target) or (addr == 0x53ec4b0 and raw == 281)):
                raise AssertionError()
            row['status'] = 'unmatched'
            return
        length, _, dests = MATCHES[addr]
        if not (len(code) == length == len(target)):
            raise AssertionError()
        expected = [(9 if d in SLOTS or d in (COPY, MOVE) else 4, ROLES[d], d) for d in dests]
        fields, symbols = prior.extract(obj, sec, expected, read)
        insns = list(decoder.disasm(target, addr))
        if not (sum(i.size for i in insns) == length):
            raise AssertionError()
        by_end = {i.address+i.size-addr: i for i in insns}
        children = []
        for f, n, d in zip(fields, symbols, dests, strict=True):
            ins = by_end[f['offset']+4]
            if f['kind'] == 4:
                if not (ins.bytes[:-4] in (b'\xe8', b'\xe9')):
                    raise AssertionError()
            else:
                if not (ins.bytes[:-4] in (b'\xff\x15', b'\xff\x25', b'\x4c\x8b\x25', b'\x4c\x8b\x3d')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d))
            if d in (COPY, MOVE, RESUME, FREE, PANIC, 0x64df588, 0x64df498):
                continue
            va = SLOTS.get(d, d)
            n = n.removeprefix('.text.')
            # ThinLTO may leave identical local names in distinct CGUs.
            # Follow the actual section symbol when this edge is local.
            reloc = next(r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                         if r['r_offset'] == f['offset'])
            ref = obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            if ref['st_shndx'] == 'SHN_UNDEF':
                body, = [v for v in objects[n] if v[1]['st_info']['bind'] != 'STB_LOCAL']
            else:
                body, = [v for v in objects[n] if v[0] is obj and
                         v[1]['st_shndx'] == ref['st_shndx']]
            if not (bindings.setdefault(va, body) == body):
                raise AssertionError()
            children.append(va)
        if not (prior.equal(addr, target, code, fields, dests)):
            raise AssertionError()
        if not (not prior.equal(addr, target[1:], code, fields, dests)):
            raise AssertionError()
        if not (not prior.equal(addr, target+b'\0', code, fields, dests)):
            raise AssertionError()
        for i in range(length):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not prior.equal(addr, bad, code, fields, dests)):
                raise AssertionError()
        row.update(status='relocation-qualified', destinations=dests, symbols=symbols,
                   relocations=fields, unwind=unwind(obj, sym, frame, read))
        print('  outside fields equal', length-4*len(fields), 'rejected short, long and', length, 'bit flips')
        for va in children:
            visit(va)

    visit(ROOT)
    if not (set(rows) == MATCHES.keys() | {0x53ec4b0, 0x51666d0, 0x36e3880, 0x5250060, 0x57dbb30}):
        raise AssertionError()
    if not (rows[0x5b17f00]['source_body_sha256'] == rows[0x57dd750]['source_body_sha256']):
        raise AssertionError()
    if not (rows[0x5b17f00]['destinations'] == rows[0x57dd750]['destinations']):
        raise AssertionError()
    main = rows.pop(ROOT)
    main.update(source_offset=0, callers=CALLERS, method='nested maps, 136-byte row',
                helpers=list(rows.values()))
    return root_body[2].data(), main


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

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [trace(build(Path(tmp) / part), frames, read, decoder, text)
                         for part in ('first', 'second')]
    if not (first == second):
        raise AssertionError()
    blob, row = first
    rows = [row]
    print('two builds agree, registered scope', row['raw_equal'], '/', len(blob), 'raw')
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
