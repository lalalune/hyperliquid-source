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
WINDOW_PREFIX = 'node115-foundation-signed-rows-'
FREE, RESUME = 0x64df4a0, 0x63f0a50


ROOT = 0x4db2b80
TARGETS = [ROOT]
CALLERS = [(0x5980c10, 0x5980f7f), (0x5991f00, 0x5992197), (0x599a5d0, 0x599a863)]
PANIC = 0x64df4c0
COPY, MOVE = 0x64df508, 0x64df568
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e8490: 0x36f86a0, 0x64e8558: 0x3701e90,
         0x64df588: 0x635a7a0, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
         0x64df490: 0x141e251, 0x64df480: 0x6355830, 0x64e5930: 0x36f1710}
# Complete object extent, LSDA size, destinations in relocation order.
MATCHES = {
    ROOT: (533, 60, [0x5b10a50, 0x5162470, FREE, 0x5805940, 0x53e67a0, 0x64e8490,
                     0x4deda60, PANIC, 0x4defad0, PANIC, 0x5b10a50, FREE, RESUME, PANIC]),
    0x5162470: (413, 48, [0x5add270, 0x64df480, 0x4ccc300, FREE, 0x53e67a0, 0x64df490,
                          0x64e5930, 0x51b8360, PANIC, 0x51b8360, RESUME, PANIC]),
    0x5add270: (380, 52, [0x59ce610, MOVE, 0x5963a10, COPY, 0x59ce610, PANIC,
                          0x5b142e0, RESUME, PANIC]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x53e67a0: (404, 0, [COPY]),
    0x5805940: (393, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57be8c0, RESUME]),
    0x57be8c0: (163, 0, [MOVE, COPY]),
    0x4defad0: (100, 12, [0x5859230, FREE, FREE, RESUME]),
    0x5859230: (297, 48, [0x57d96a0]*3 + [PANIC, 0x57d96a0, 0x57dfc60, RESUME, PANIC, PANIC]),
    0x57dfc60: (103, 24, [0x57d96a0, 0x57d96a0, RESUME, PANIC]),
}
for twin in (0x5b10a50, 0x57d96a0):
    MATCHES[twin] = (243, 16, [FREE, 0x51da3a0, FREE, FREE, RESUME])
for twin in (0x4deda60, 0x51b8360, 0x5b142e0):
    MATCHES[twin] = (198, 28, [0x5b10a50, FREE, 0x5b10a50, FREE, RESUME, PANIC])
ROLES = {
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume',
    COPY: 'memcpy', MOVE: 'memmove', 0x64df588: '_rjem_realloc', 0x64df498: 'handle_error',
    0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error',
    0x5805940: 'shrink_to', 0x57be8c0: '5Guard', 0x53e67a0: 'insertion_sort_shift_left',
    0x5162470: 'from_iter', 0x64e8490: 'driftsort_main', 0x64e5930: 'driftsort_main',
    0x5b10a50: 'drop_in_placeTx', 0x57d96a0: 'drop_in_placeTx', 0x51da3a0: 'dying_next',
    0x4deda60: '3vec3Vec', 0x51b8360: '3vec3Vec', 0x5b142e0: '3vec3Vec',
    0x4defad0: '8VecDeque', 0x5859230: '8VecDeque', 0x57dfc60: 'drop_in_place',
    0x5add270: 'spec_from_iter', 0x4ccc300: '6append', 0x59ce610: '8IntoIter',
    0x5963a10: 'do_reserve', 0x5963650: 'finish_grow',
}
GAPS = {0x51da3a0, 0x4ccc300, 0x59ce610, 0x5963650, 0x36f1710, 0x36f86a0}
# Private instance of the previous packet's FDE verifier and shard formatter.
nested.HERE, nested.WINDOW_PREFIX, nested.MATCHES = HERE, WINDOW_PREFIX, MATCHES
unwind, build_delta = nested.unwind, nested.build_delta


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
        assert obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sec.data_size == sym['st_size']
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def trace(objects, frames, read, decoder, text):
    root, = [name for name in objects if '16from_unique_rows' in name]
    root_body, = objects[root]
    bindings = {ROOT: root_body}
    rows = {}
    for start, site in CALLERS:
        assert start <= site <= frames[start]['end'] - 5
        ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
        assert ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == ROOT
        print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(ROOT), flush=True)

    def visit(addr):
        if addr in rows:
            return
        obj, sym, sec = bindings[addr]
        name = sym.name
        code = sec.data()
        frame = frames[addr]
        end = frame['end']
        assert text['sh_addr'] <= addr < end <= text['sh_addr'] + text.data_size
        target = read(addr, end-addr)
        raw = sum(a == b for a, b in zip(code, target)) if len(code) == len(target) else None
        row = dict(start=addr, end=end, frame=frame, symbol=name, source_length=len(code),
                   source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw)
        rows[addr] = row
        print(hex(addr), 'source/target', len(code), len(target), 'raw', raw, flush=True)
        if addr not in MATCHES:
            if len(code) == len(target):
                assert addr == 0x59ce610
                masked = {r['r_offset']+i for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                          for i in range(4)}
                diff = [i for i in range(len(code)) if i not in masked and code[i] != target[i]]
                assert diff == list(range(41, 48))
                assert code[41:48].hex() == '49ffc40f1f4000'
                assert target[41:48].hex() == '4883c70849ffc4'
                assert rel(target, 65, addr)+4 == 0x5946f70
                print('  +41..48 source', code[41:48].hex(), 'target', target[41:48].hex(), flush=True)
                row['unmasked_mismatches'] = diff
                print('  unmatched outside relocation fields', diff, flush=True)
            row['status'] = 'unmatched'
            return
        length, _, dests = MATCHES[addr]
        assert len(code) == length == len(target)
        expected = [(9 if d in SLOTS or d in (COPY, MOVE) else 4, ROLES[d], d) for d in dests]
        fields, symbols = prior.extract(obj, sec, expected, read)
        insns = list(decoder.disasm(target, addr))
        assert sum(i.size for i in insns) == length
        by_end = {i.address+i.size-addr: i for i in insns}
        children = []
        for f, n, d in zip(fields, symbols, dests, strict=True):
            ins = by_end[f['offset']+4]
            if f['kind'] == 4:
                assert ins.bytes[:-4] in (b'\xe8', b'\xe9')
            else:
                assert ins.bytes[:-4] in (b'\xff\x15', b'\xff\x25', b'\x4c\x8b\x25', b'\x4c\x8b\x3d', b'\x4c\x8b\x2d')
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d), flush=True)
            if d in (COPY, MOVE, RESUME, FREE, PANIC, 0x64df588, 0x64df498, 0x64df480, 0x64df490):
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
                assert va == 0x53e67a0 and old[2].data() == body[2].data()
                fields2, _ = prior.extract(body[0], body[2], [(9, 'memcpy', COPY)], read)
                assert prior.equal(va, read(va, 404), body[2].data(), fields2, [COPY])
                unwind(body[0], body[1], frames[va], read)
            children.append(va)
        assert prior.equal(addr, target, code, fields, dests)
        assert not prior.equal(addr, target[1:], code, fields, dests)
        assert not prior.equal(addr, target+b'\0', code, fields, dests)
        for i in range(length):
            bad = bytearray(target)
            bad[i] ^= 1
            assert not prior.equal(addr, bad, code, fields, dests)
        if addr == ROOT:
            other = 0x4db5310
            assert frames[other]['end'] == other + length
            alternate = read(other, length)
            actual = [rel(alternate, f['offset'], other)+4 for f in fields]
            changed = [(x, y) for x, y in zip(dests, actual) if x != y]
            assert changed == [(0x5162470, 0x5166bc0), (0x64e8490, 0x64e8558),
                               (0x4deda60, 0x4deeff0), (0x4defad0, 0x4df0580)]
            assert prior.equal(other, alternate, code, fields, actual)
            assert not prior.equal(other, alternate, code, fields, dests)
            print('excluded twin', hex(other), [(hex(x), hex(y)) for x, y in changed], flush=True)
        row.update(status='relocation-qualified', destinations=dests, symbols=symbols,
                   relocations=fields, unwind=unwind(obj, sym, frame, read))
        print('  outside fields equal', length-4*len(fields), 'rejected short, long and', length, 'bit flips', flush=True)
        for va in children:
            visit(va)

    visit(ROOT)
    assert set(rows) == MATCHES.keys() | GAPS
    for group in [(0x5b10a50, 0x57d96a0), (0x4deda60, 0x51b8360, 0x5b142e0)]:
        for field in ('source_body_sha256', 'destinations'):
            assert len({str(rows[a][field]) for a in group}) == 1
    main = rows.pop(ROOT)
    main.update(source_offset=0, callers=CALLERS, method='signed key, map and deque, 136-byte row',
                helpers=list(rows.values()))
    return root_body[2].data(), main


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(image) == SHA
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__, flush=True)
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
        assert r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr
        print('RELATIVE', hex(slot), hex(addr), flush=True)
    for slot, name in [(0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
        r = dyn[slot]
        assert r['r_info_type'] == 6 and r['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name
    stub = read(RESUME, 6)
    assert stub[:2] == b'\xff\x25' and rel(stub, 2, RESUME)+4 == 0x64ee178
    r = dyn[0x64ee178]
    assert r['r_info_type'] == 7 and r['r_addend'] == 0
    assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [trace(build(Path(tmp) / part), frames, read, decoder, text)
                         for part in ('first', 'second')]
        for cfg in ('no_iter', 'wrong_stride'):
            objects = build(Path(tmp) / cfg, cfg)
            body, = [v[0] for k, v in objects.items() if '16from_unique_rows' in k]
            code = body[2].data()
            print('control', cfg, 'constructor bytes', len(code), flush=True)
            if cfg == 'no_iter':
                assert len(code) == 462
            else:
                assert code == first[0]
                drops = {sec.data() for k, group in objects.items() if 'drop_in_placeTx' in k
                         for _, _, sec in group}
                print('control', cfg, 'row drop sizes', sorted(map(len, drops)), flush=True)
                assert {len(data) for data in drops} == {251}
    assert first == second
    blob, row = first
    rows = [row]
    print('two builds agree, registered scope', row['raw_equal'], '/', len(blob), 'raw', flush=True)
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert data == (HERE / name).read_bytes()
        print(name, sha(data), flush=True)


if __name__ == '__main__':
    main()
