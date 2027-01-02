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
PRIOR = HERE.parent / 'RE-001-node115-l1map-nested-rows/census.py'
spec = importlib.util.spec_from_file_location('nested', PRIOR)
nested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nested)
prior = nested.prior
sha, run, rel = prior.sha, prior.run, prior.rel
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FREE, RESUME = 0x64df4a0, 0x63f0a50


ROOT = 0x4db2f80
TARGETS = [ROOT]
CALLERS = [(0x5985e20, 0x5986057), (0x59bc1b0, 0x59bc327), (0x59bff80, 0x59c012a)]
PANIC = 0x64df4c0
COPY, MOVE = 0x64df508, 0x64df568
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e8458: 0x36e7630, 0x64e5150: 0x36ed410,
         0x64df588: 0x635a7a0, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
         0x64df490: 0x141e251, 0x64df480: 0x6355830, 0x64ea118: 0x4269f00, 0x64ea5e8: 0x42ee1c0,
         0x64df6b8: 0x1680e80, 0x64df570: 0x16817e0, 0x64dfb58: 0x1686060,
         0x64840d0: 0x440d59, 0x64840e8: 0x440d59}
VECTORS = (0x4deb000, 0x51b4200, 0x5b0f980, 0x36d06a0)
MATCHES = {
    ROOT: (472, 44, [FREE, 0x5158d40, FREE, 0x58057d0, 0x53edaf0, 0x64e8458, 0x4deb000,
                     RESUME, 0x4ded330, RESUME, PANIC]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x5adbeb0: (360, 40, [FREE, MOVE, 0x5963a10, COPY, 0x59d5610, 0x5b0f980, RESUME, PANIC]),
    0x57c0390: (139, 0, [MOVE, COPY]),
    0x585ed10: (273, 0, [FREE, FREE]),
    0x5158d40: (376, 28, [0x5adbeb0, 0x64df480, 0x4cc1600, FREE, 0x53edaf0, 0x64df490,
                          0x64e5150, 0x51b4200, RESUME]),
    0x58057d0: (362, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57c0390, RESUME]),
    0x53edaf0: (191, 0, []),
    0x4ded330: (94, 12, [0x585ed10, FREE, FREE, RESUME]),
    0x439ac50: (1536, 16, [0x64dfb58, COPY, RESUME]),
    0x435aee0: (198, 0, [0x435aee0] * 3),
}
for addr in VECTORS:
    MATCHES[addr] = (137, 0, [FREE, FREE])
for main_sort, drift, slot in [(0x36ed410, 0x3e71cd0, 0x64ea118), (0x36e7630, 0x3eb6c90, 0x64ea5e8)]:
    MATCHES[main_sort] = (278, 20, [0x64df498, 0x64df480, drift, FREE, 0x64df498, 0x36d06a0, RESUME])
    MATCHES[drift] = (1710, 0, [slot, COPY, slot, slot, COPY, slot])
    MATCHES[SLOTS[slot]] = (1382, 0, [0x439ac50, 0x435aee0, COPY, slot, COPY, drift, 0x7c95f1,
                                     0x64840d0, 0x64df6b8, 0x64840e8, 0x64df570])
ROLES = {
    0x5963650: 'finish_grow', 0x5963a10: 'do_reserve', 0x59d5610: '8IntoIter',
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume',
    COPY: 'memcpy', MOVE: 'memmove', 0x64df588: '_rjem_realloc', 0x64df498: 'handle_error',
    0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error',
    0x58057d0: 'shrink_to', 0x57c0390: '5Guard', 0x53edaf0: 'insertion_sort_shift_left',
    0x5158d40: 'from_iter', 0x64e8458: 'driftsort_main', 0x64e5150: 'driftsort_main',
    0x4ded330: '8VecDeque', 0x585ed10: '8VecDeque', 0x5adbeb0: 'spec_from_iter', 0x4cc1600: '6append',
    0x3e71cd0: '5drift4sort', 0x3eb6c90: '5drift4sort', 0x64ea118: 'quicksort', 0x64ea5e8: 'quicksort',
    0x439ac50: 'small_sort_general_with_scratch', 0x435aee0: 'median3_rec',
    0x64dfb58: 'panic_on_ord_violation', 0x64df570: 'slice_index_fail', 0x64df6b8: 'panic_fmt',
    0x7c95f1: '.Lanon.', 0x64840d0: '.Lanon.', 0x64840e8: '.Lanon.',
    **dict.fromkeys(VECTORS, '3vec3Vec'),
}
GAPS = {0x5963650, 0x59d5610, 0x4cc1600}
DATA = {0x7c95f1, 0x64840d0, 0x64840e8}
IMPORTS = {COPY, MOVE, FREE, RESUME, PANIC, 0x64df588, 0x64df498, 0x64df480, 0x64df490,
           0x64dfb58, 0x64df570, 0x64df6b8}


def check_data(obj, section_symbol, dest, read):
    section = obj.get_section(section_symbol['st_shndx'])
    if not (section_symbol['st_value'] == 0):
        raise AssertionError()
    if dest == 0x7c95f1:
        if not (section.data() == read(dest, 9) == b'mid > len'):
            raise AssertionError()
        return
    if not (section.data() == bytes(8) + read(dest+8, 16)):
        raise AssertionError()
    entry, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
    if not ((entry['r_offset'], entry['r_addend'], entry['r_info_type']) == (0, 0, 1)):
        raise AssertionError()
    path = obj.get_section_by_name('.symtab').get_symbol(entry['r_info_sym'])
    if not (path['st_value'] == 0):
        raise AssertionError()
    raw = obj.get_section(path['st_shndx']).data()
    if not (raw == read(SLOTS[dest], 96) and raw.endswith(b'/stable/quicksort.rs\0')):
        raise AssertionError()
    values = struct.unpack('<QII', section.data()[8:])
    if not (values == (95, 77, 31) if dest == 0x64840d0 else values == (95, 71, 23)):
        raise AssertionError()
    print('Location', hex(dest), raw[:-1].decode(), values)


# Private instance of the previous packet's FDE verifier.
nested.MATCHES = MATCHES
unwind = nested.unwind


def build(out, cfg=None):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    if cfg:
        rust += ['--cfg', cfg]
    run(rust + ['--crate-type=lib', '-Clinker-plugin-lto', HERE / 'rows.rs'])
    run(rust + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', nested.DRIVER])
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
            row['status'] = 'unreviewed'
            return
        length, _, dests = MATCHES[addr]
        if not (len(code) == length == len(target)):
            raise AssertionError()
        expected = [(2 if d in DATA else 9 if d in SLOTS or d in (COPY, MOVE) else 4, ROLES[d], d) for d in dests]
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
            elif f['kind'] == 2:
                if not (ins.mnemonic == 'lea' and 'rip' in ins.op_str):
                    raise AssertionError()
            else:
                if not (ins.bytes[:-4] in (b'\x48\x8b\x2d', b'\x48\x8b\x1d', b'\xff\x15', b'\xff\x25', b'\x4c\x8b\x25', b'\x4c\x8b\x3d', b'\x4c\x8b\x2d')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d))
            if d in IMPORTS:
                continue
            va = SLOTS.get(d, d)
            n = n.removeprefix('.text.')
            # ThinLTO may leave identical local names in distinct CGUs.
            # Follow the actual section symbol when this edge is local.
            reloc = next(r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                         if r['r_offset'] == f['offset'])
            ref = obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            if d in DATA:
                check_data(obj, ref, d, read)
                continue
            if ref['st_shndx'] == 'SHN_UNDEF':
                body, = [v for v in objects[n] if v[1]['st_info']['bind'] != 'STB_LOCAL']
            else:
                body, = [v for v in objects[n] if v[0] is obj and
                         v[1]['st_shndx'] == ref['st_shndx']]
            # LLVM aliases can name a single section differently. Use its
            # canonical function when checking the associated LSDA name.
            if not body[2].name.endswith('.' + body[1].name):
                body, = [v for v in objects[body[2].name[6:]] if v[0] is body[0]
                         and v[1]['st_shndx'] == body[1]['st_shndx']]
            old = bindings.setdefault(va, body)
            if old != body:
                # Both comparator instances can share a linked callee.
                if not (va in (0x53edaf0, 0x435aee0, 0x439ac50, 0x36d06a0)):
                    raise AssertionError()
                size, _, links = MATCHES[va]
                expect = [(9 if x in SLOTS or x in (COPY, MOVE) else 4, ROLES[x], x) for x in links]
                fields2, _ = prior.extract(body[0], body[2], expect, read)
                if not (prior.equal(va, read(va, size), body[2].data(), fields2, links)):
                    raise AssertionError()
                unwind(body[0], body[1], frames[va], read)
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
    if not (set(rows) == MATCHES.keys() | GAPS):
        raise AssertionError()
    for key in ('source_body_sha256', 'destinations'):
        if not (len({tuple(rows[a][key]) for a in VECTORS}) == 1):
            raise AssertionError()
    main = rows.pop(ROOT)
    main.update(source_offset=0, callers=CALLERS, method='unsigned key, optional 24-byte elements, 40-byte row',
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
    for slot, name in [(0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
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
        wrong = build(Path(tmp) / 'wrong_stride', 'wrong_stride')
        code, = [v[0][2].data() for k, v in wrong.items() if '16from_unique_rows' in k]
        print('16-byte stride control', len(code), sha(code))
        if not (len(code) == 468 and len(first[0]) == 472):
            raise AssertionError()
    if not (first == second):
        raise AssertionError()
    blob, row = first
    rows = [row]
    print('two builds agree, constructor', row['raw_equal'], '/', len(blob), 'raw')
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
