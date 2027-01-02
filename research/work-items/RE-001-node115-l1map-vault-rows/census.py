"""RE-001. Static #115 L1Map comparison, from the repository root. MIT."""
import importlib.util
import io
import json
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


ROOT = 0x4dac840
TARGETS = [ROOT]
CALLERS = [(0x5990870, 0x5990b75), (0x59a47c0, 0x59a4a29), (0x59ccf10, 0x59cd161)]
PANIC = 0x64df4c0
COPY, MOVE, CMP = 0x64df508, 0x64df568, 0x64dfb50
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e84b8: 0x36e3e40,
         0x64df588: 0x635a7a0, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
         0x64df490: 0x141e251, 0x64df480: 0x6355830, 0x64e5620: 0x36ecc20}
DROP = 0x5b242d0
VECTORS = (0x4dfd560, 0x51c81d0, 0x5b28270)
MATCHES = {
    ROOT: (561, 60, [DROP, 0x516fd80, FREE, 0x580bd60, 0x53e6550, 0x64e84b8, 0x4dfd560, PANIC,
                    0x4de8b30, PANIC, DROP, FREE, RESUME, PANIC]),
    0x5242510: (139, 0, [0x51dc470]),
    0x59d4c30: (194, 28, [0x59563c0, FREE, 0x59563c0, FREE, RESUME, PANIC]),
    0x516fd80: (401, 48, [0x5ade760, 0x64df480, 0x4ccdb60, FREE, 0x53e6550, 0x64df490,
                          0x64e5620, 0x51c81d0, PANIC, 0x51c81d0, RESUME, PANIC]),
    0x5ade760: (376, 52, [0x59d4c30, MOVE, 0x5963a10, COPY, 0x59d4c30, PANIC,
                         0x5b28270, RESUME, PANIC]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x53e6550: (288, 0, [COPY, CMP, CMP]),
    0x580bd60: (354, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57be830, RESUME]),
    0x57be830: (143, 0, [MOVE, COPY]),
    0x4de8b30: (92, 12, [0x5859360, FREE, FREE, RESUME]),
    0x5859360: (281, 48, [0x57e3f70, 0x57e3f70, 0x57e3f70, PANIC, 0x57e3f70,
                          0x57dbc50, RESUME, PANIC, PANIC]),
    0x57dbc50: (103, 24, [0x57e3f70, 0x57e3f70, RESUME, PANIC]),
}
for cleanup in (DROP, 0x57e3f70):
    MATCHES[cleanup] = (270, 32, [FREE, FREE, 0x524fc70, FREE, 0x51dc470, 0x5242510, RESUME, PANIC])
for vector in VECTORS:
    MATCHES[vector] = (194, 28, [DROP, FREE, DROP, FREE, RESUME, PANIC])
ROLES = {
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume',
    COPY: 'memcpy', MOVE: 'memmove', CMP: 'memcmp', 0x64df588: '_rjem_realloc',
    0x64df498: 'handle_error', 0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error',
    DROP: 'drop_in_placeTAhj14_', 0x524fc70: '8BTreeMap', 0x51dc470: 'dying_next',
    0x5242510: 'SetValZST', 0x59563c0: 'drop_in_placeTAhj14_',
    0x580bd60: 'shrink_to', 0x57be830: '5Guard', 0x53e6550: 'insertion_sort_shift_left',
    0x516fd80: 'from_iter', 0x64e84b8: 'driftsort_main', 0x64e5620: 'driftsort_main',
    0x5ade760: 'spec_from_iter', 0x4ccdb60: '6append', 0x59d4c30: '8IntoIter',
    0x5963650: 'finish_grow', 0x5963a10: 'do_reserve',
    0x4de8b30: '8VecDeque', 0x5859360: '8VecDeque', 0x57e3f70: 'drop_in_placeTAhj14_',
    0x57dbc50: 'drop_in_placeINtNv',
    **dict.fromkeys(VECTORS, '3vec3Vec'),
}
GAPS = {0x524fc70, 0x51dc470, 0x59563c0, 0x5963650, 0x4ccdb60, 0x36e3e40, 0x36ecc20}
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
        expected = [(9 if d in SLOTS or d in (CMP, COPY, MOVE) else 4, ROLES[d], d) for d in dests]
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
                if not (ins.bytes[:-4] in (b'\x48\x8b\x2d', b'\x48\x8b\x1d', b'\xff\x15', b'\xff\x25', b'\x4c\x8b\x25', b'\x4c\x8b\x3d', b'\x4c\x8b\x2d')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d))
            if d in (CMP, COPY, MOVE, RESUME, FREE, PANIC, 0x64df588, 0x64df498, 0x64df480, 0x64df490):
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
            old = bindings.setdefault(va, body)
            if old != body:
                # The two sort comparators lower to a shared insertion sort in #115.
                if not (va == 0x53e6550 and old[2].data() == body[2].data()):
                    raise AssertionError()
                fields2, _ = prior.extract(body[0], body[2], [(9, 'memcpy', COPY)] + [(9, 'memcmp', CMP)] * 2, read)
                if not (prior.equal(va, read(va, 288), body[2].data(), fields2, [COPY, CMP, CMP])):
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
        if addr == ROOT:
            other = 0x2da9330
            if not (frames[other]['end'] == other + length):
                raise AssertionError()
            alternate = read(other, length)
            actual = [rel(alternate, f['offset'], other)+4 for f in fields]
            changed = [(x, y) for x, y in zip(dests, actual) if x != y]
            if not (changed == [(DROP, 0x2310430), (0x516fd80, 0x23ae140),
                               (0x580bd60, 0x24d1d00), (0x53e6550, 0x26c8700),
                               (0x4dfd560, 0x2e05230), (0x4de8b30, 0x2ddb690), (DROP, 0x2310430)]):
                raise AssertionError()
            if not (prior.equal(other, alternate, code, fields, actual)):
                raise AssertionError()
            if not (not prior.equal(other, alternate, code, fields, dests)):
                raise AssertionError()
            print('excluded twin', hex(other), [(hex(x), hex(y)) for x, y in changed])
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
        if not (rows[DROP][key] == rows[0x57e3f70][key]):
            raise AssertionError()
    main = rows.pop(ROOT)
    main.update(source_offset=0, callers=CALLERS, method='20-byte key, 208-byte Vault layout',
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
    for slot, name in [(COPY, 'memcpy'), (MOVE, 'memmove'), (CMP, 'memcmp')]:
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
        wrong = build(Path(tmp) / 'no_set_iter', 'no_set_iter')
        code, = [v[0][2].data() for k, v in wrong.items() if '16from_unique_rows' in k]
        if not (code == first[0]):
            raise AssertionError()
        drops = {len(sec.data()) for k, values in wrong.items() if 'drop_in_placeTAhj14_' in k
                 for _, _, sec in values}
        if not (drops == {162}):
            raise AssertionError()
        print('without set iterator, constructor still equal, row drops', drops, 'versus 270')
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
