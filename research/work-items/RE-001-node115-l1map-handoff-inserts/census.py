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
BASE = HERE.parent / 'RE-001-node115-l1map-payload-inserts'
spec = importlib.util.spec_from_file_location('payload', BASE / 'census.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
sha, run, rel, SHA = c.sha, c.run, c.rel, c.SHA
MEMCMP, RESUME = c.MEMCMP, c.RESUME
WINDOW_PREFIX = 'node115-foundation-handoff-inserts-'
TARGETS = {
    0x3ce0ac0: ('composite', '20-byte and u64 composite key with 12-byte value',
                1476, [(0x44d7b10, 0x44d7edd)]),
    0x3ce2d10: ('diagnostic', 'u64 key with diagnostic string vector', 1764,
                [(0x369a480, 0x369b011)]),
}
SLOTS = {
    0x6465038: 0x4344f8,
    0x6465068: 0x430444,
    0x6465080: 0x4344f8,
    0x6465098: 0x4344f8,
    0x64650b0: 0x4344f8,
    0x64650c8: 0x4344f8,
    0x6465110: 0x4344f8,
    0x6465128: 0x4344f8,
    0x6465140: 0x4344f8,
    0x6465158: 0x4344f8,
    0x64651a0: 0x4344f8,
    0x647dc88: 0x4402cd,
    0x64840d0: 0x440d59,
    0x64840e8: 0x440d59,
    0x648f368: 0x44f0e9,
    0x64df480: 0x6355830,
    0x64df490: 0x141e251,
    0x64df498: 0x141e264,
    0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab,
    0x64df570: 0x16817e0,
    0x64df580: 0x635a790,
    0x64df588: 0x635a7a0,
    0x64df590: 0x63577f0,
    0x64df6b8: 0x1680e80,
    0x64df730: 0x1680e60,
    0x64df770: 0x1680bd0,
    0x64df830: 0x1680c10,
    0x64dfb58: 0x1686060,
    0x64e6660: 0x43bc3d0,
    0x64e91e8: 0x36ef990,
    0x64e9218: 0x36f06c0,
    0x64e9d88: 0x4269780,
    0x64e9e90: 0x42880e0,
    0x64ea7a8: 0x43bbe20,
    0x64ead08: 0x455eba0,
    0x64ead58: 0x455f650,
}
DATA = {
    0x4585c0, 0x6465038, 0x6465068, 0x6465080, 0x6465098, 0x64650b0, 0x64650c8, 0x6465110,
    0x6465128, 0x6465140, 0x6465158, 0x64651a0, 0x647dc88, 0x64840d0, 0x64840e8, 0x648f368,
    0x797cfc, 0x797d67, 0x797df5, 0x797e1d, 0x797ed4, 0x7c624d, 0x7c95f1, 0x7d3dad,
}
ROLES = c.ROLES | dict.fromkeys(DATA, 'anon.') | {
    0x34b6570: 'insert_recursing', 0x3571000: 'bulk_push', 0x37059f0: 'insert_entry',
    0x3890b00: '9from_iter', 0x3905a40: 'dying_next', 0x3938900: 'IntoIter',
    0x3daa640: 'spec_from_iter', 0x3db4910: 'spec_from_iter', 0x3e4ec40: 'drift4sort',
    0x435feb0: 'median3_rec', 0x436f7f0: 'insertion_sort_shift_left',
    0x437ad50: 'small_sort_general_with_scratch', 0x454a7e0: 'insert_mut',
    0x45562e0: 'binary_search_by', 0x456ecb0: 'wrap_copy',
    0x64e91e8: 'driftsort_main', 0x64e9e90: 'quicksort', 0x64ea7a8: 'grow_one',
    0x64ead58: '4grow',
    **dict.fromkeys((0x34a82b0, 0x36cedd0, 0x38ebd50, 0x3d834f0), 'drop_in_place'),
    0x35158a0: 'insert_recursing', 0x35997e0: 'bulk_push', 0x37072c0: 'insert_entry',
    0x388e480: '9from_iter', 0x390b960: 'dying_next', 0x3dcc650: 'spec_from_iter',
    0x3dd3110: 'spec_from_iter', 0x3e3fd50: 'drift4sort', 0x435e270: 'median3_rec',
    0x4365220: 'sort4_stable', 0x4372d90: 'insertion_sort_shift_left',
    0x43a7550: 'small_sort_general_with_scratch', 0x43bd910: 'do_reserve_and_handle',
    0x4549930: 'insert_mut', 0x4557490: 'binary_search_by', 0x456f3b0: 'wrap_copy',
    0x64dfb58: 'panic_on_ord_violation', 0x64e6660: 'grow_one', 0x64e9218: 'driftsort_main',
    0x64e9d88: 'quicksort', 0x64ead08: '4grow',
}
GAPS = {
    0x390b960: (958, 938),
    0x3dcc650: (466, 718),
    0x35997e0: (2212, 1491),
    0x43bc3d0: (168, 100),
    0x3daa640: (724, 989),
    0x43bbe20: (178, 100),
}
# Source section size, LSDA size and #115 operand targets in relocation order.
MATCHES = {
    0x3ce0ac0: (1460, 36, [
        0x3dd3110, 0x390b960, 0x4557490, 0x388e480, 0x4549930, 0x64df4a0, 0x390b960, 0x64dfb50,
        0x37072c0, 0x7c624d, 0x647dc88, 0x64df770, 0x63f0a50, 0x63f0a50,
    ]),
    0x3dd3110: (673, 64, [
        0x64df498, 0x64df480, 0x390b960, 0x390b960, 0x43bd910, 0x390b960, 0x64df4c0, 0x390b960,
        0x64df4c0, 0x64df4a0, 0x63f0a50, 0x390b960, 0x63f0a50, 0x64df4c0,
    ]),
    0x43bd910: (142, 0, [0x64df498, 0x43bd550, 0x64df498]),
    0x43bd550: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x4557490: (812, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x388e480: (425, 28, [
        0x3dcc650, 0x64df480, 0x35997e0, 0x64df4a0, 0x4372d90, 0x64df490, 0x64e9218, 0x64df4a0,
        0x63f0a50,
    ]),
    0x4372d90: (356, 0, [0x64dfb50]),
    0x36f06c0: (262, 20, [
        0x64df498, 0x64df480, 0x3e3fd50, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50,
    ]),
    0x3e3fd50: (1935, 0, [
        0x64e9d88, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9d88, 0x64e9d88, 0x64df508,
        0x64dfb50, 0x64dfb50, 0x64e9d88,
    ]),
    0x4269780: (1912, 0, [
        0x43a7550, 0x64dfb50, 0x64dfb50, 0x435e270, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64e9d88,
        0x64dfb50, 0x64dfb50, 0x64df508, 0x64dfb50, 0x3e3fd50, 0x7c95f1, 0x64840d0, 0x64df6b8,
        0x64840e8, 0x64df570,
    ]),
    0x43a7550: (1518, 20, [
        0x4365220, 0x4365220, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb58,
        0x64df508, 0x63f0a50,
    ]),
    0x4365220: (504, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x435e270: (313, 0, [0x435e270, 0x435e270, 0x435e270, 0x64dfb50, 0x64dfb50]),
    0x4549930: (261, 0, [0x64ead08, 0x456f3b0, 0x456f3b0, 0x7d3dad, 0x648f368, 0x64df6b8]),
    0x455eba0: (164, 0, [0x64e6660, 0x64df568, 0x64df508]),
    0x456f3b0: (758, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x37072c0: (331, 0, [0x35158a0, 0x64df480, 0x64df490, 0x4585c0, 0x6465080, 0x64df730]),
    0x35158a0: (3394, 60, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df480, 0x64df508, 0x64df508,
        0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x6465128, 0x64df570, 0x6465140,
        0x64df570, 0x797e1d, 0x6465158, 0x64df730, 0x64df490, 0x797df5, 0x6465110, 0x64df730,
        0x6465128, 0x64df570, 0x64df490, 0x6465068, 0x64df830, 0x64df490, 0x64650c8, 0x64df830,
        0x797d67, 0x6465098, 0x64df730, 0x4585c0, 0x64650b0, 0x64df730, 0x64df4a0, 0x64df4a0,
        0x63f0a50,
    ]),
    0x3ce2d10: (1773, 76, [
        0x3db4910, 0x3905a40, 0x64df4a0, 0x3905a40, 0x45562e0, 0x3890b00, 0x454a7e0, 0x64df4a0,
        0x64df4a0, 0x3905a40, 0x64df4a0, 0x3905a40, 0x37059f0, 0x64df4a0, 0x7c624d, 0x647dc88,
        0x64df770, 0x7c624d, 0x647dc88, 0x64df770, 0x64df4a0, 0x63f0a50,
    ]),
    0x3db4910: (662, 76, [
        0x64df498, 0x64df480, 0x3905a40, 0x3905a40, 0x64df4a0, 0x3905a40, 0x43bd910, 0x3938900,
        0x64df4c0, 0x3938900, 0x64df4c0, 0x3d834f0, 0x63f0a50, 0x3938900, 0x63f0a50, 0x64df4c0,
    ]),
    0x3938900: (137, 0, [0x3905a40, 0x64df4a0, 0x3905a40]),
    0x3d834f0: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x45562e0: (289, 0, []),
    0x3890b00: (386, 28, [
        0x3daa640, 0x64df480, 0x3571000, 0x64df4a0, 0x436f7f0, 0x64df490, 0x64e91e8, 0x38ebd50,
        0x63f0a50,
    ]),
    0x3571000: (2301, 56, [
        0x64df4a0, 0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df568,
        0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df490, 0x797cfc, 0x6465038, 0x64df730,
        0x64df490, 0x4585c0, 0x64650b0, 0x64df730, 0x797ed4, 0x64651a0, 0x64df730, 0x64df490,
        0x64650c8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x34a82b0, 0x63f0a50,
    ]),
    0x34a82b0: (168, 0, [0x64df4a0, 0x64df4a0, 0x64df4a0]),
    0x436f7f0: (178, 0, []),
    0x36ef990: (292, 20, [
        0x64df498, 0x64df480, 0x3e4ec40, 0x64df4a0, 0x64df498, 0x36cedd0, 0x63f0a50,
    ]),
    0x3e4ec40: (1614, 0, [0x64e9e90, 0x64df508, 0x64e9e90, 0x64e9e90, 0x64df508, 0x64e9e90]),
    0x42880e0: (1289, 0, [
        0x435feb0, 0x64df508, 0x64e9e90, 0x64df508, 0x3e4ec40, 0x437ad50, 0x7c95f1, 0x64840d0,
        0x64df6b8, 0x64840e8, 0x64df570,
    ]),
    0x435feb0: (194, 0, [0x435feb0, 0x435feb0, 0x435feb0]),
    0x437ad50: (1345, 16, [0x64dfb58, 0x64df508, 0x63f0a50]),
    0x36cedd0: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x38ebd50: (124, 0, [0x64df4a0, 0x64df4a0]),
    0x454a7e0: (296, 16, [
        0x64ead58, 0x456ecb0, 0x456ecb0, 0x7d3dad, 0x648f368, 0x64df6b8, 0x64df4a0, 0x63f0a50,
    ]),
    0x455f650: (152, 0, [0x64ea7a8, 0x64df568, 0x64df508]),
    0x456ecb0: (627, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x37059f0: (351, 28, [
        0x34b6570, 0x64df480, 0x64df490, 0x4585c0, 0x6465080, 0x64df730, 0x64df4a0, 0x63f0a50,
    ]),
    0x34b6570: (3386, 84, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df480, 0x64df508, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480,
        0x797e1d, 0x6465158, 0x64df730, 0x6465128, 0x64df570, 0x6465140, 0x64df570, 0x64df490,
        0x797df5, 0x6465110, 0x64df730, 0x6465128, 0x64df570, 0x64df490, 0x6465068, 0x64df830,
        0x64df490, 0x64650c8, 0x64df830, 0x6465098, 0x797d67, 0x64650b0, 0x4585c0, 0x64df730,
        0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50,
    ]),
}

# Isolated import. Reuse the insert packet's checked traversal and registry format.
c.HERE = c.nested.HERE = HERE
c.WINDOW_PREFIX = c.nested.WINDOW_PREFIX = WINDOW_PREFIX
c.MATCHES = c.nested.MATCHES = MATCHES
c.GAPS, c.TARGETS, c.SLOTS, c.DATA, c.ROLES = GAPS, TARGETS, SLOTS, DATA, ROLES
build_delta = c.build_delta


def build(out, cfg, control=False):
    source = HERE / ('rows.rs' if cfg == 'composite' else 'diagnostic.rs')
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    rust += ['--cfg', cfg]
    if control:
        rust += ['--cfg', 'control']
    rust += ['--remap-path-prefix', str(HERE) + '=base/src/l1_map']
    run(rust + ['--crate-name', 'rows', '--crate-type=lib', '-Clinker-plugin-lto', source])
    link = ['-Cllvm-args=-inline-threshold=275', '-Cllvm-args=-import-instr-limit=100']
    run(rust + link + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps',
                '--extern', f'rows={out}/librows.rlib', BASE / 'driver.rs'])
    if out.name == 'first':
        run(rust + ['--crate-name', 'rows', '--test', source])
        run([out / 'rows', '--test-threads=1'])
    result = {}
    for path in sorted(out.glob('driver.rows.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if not isinstance(sym['st_shndx'], int) or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if sym['st_info']['type'] == 'STT_FUNC':
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def compare(objects, frames, read, decoder, text, addr):
    code, record = c.trace(objects, frames, read, decoder, text, addr)
    # This callee has the right size but differs outside the relocation fields.
    if addr == 0x3ce0ac0:
        return code, record
    callee, count, extent, first = 0x3905a40, 4, 938, 23
    names = [n.removeprefix('.text.') for n, d in zip(record['symbols'], record['destinations'], strict=True)
             if d == callee]
    if not (len(names) == count and len(set(names)) == 1):
        raise AssertionError()
    symbol = names[0]
    obj, sym, sec = objects[symbol][0]
    if not (len(objects[symbol]) == 1 and 'IntoIter' in symbol):
        raise AssertionError()
    frame = frames[callee]
    size = frame['end'] - frame['start']
    target = read(frame['start'], size)
    body = sec.data()
    if not (size == len(body) == extent):
        raise AssertionError()
    mask = set()
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        if not (r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4):
            raise AssertionError()
        mask.update(range(r['r_offset'], r['r_offset'] + 4))
    diff = [i for i in range(size) if i not in mask and target[i] != body[i]]
    if not (diff[0] == first):
        raise AssertionError()
    print('unmatched', hex(callee), len(diff), 'non-field differences, first at', diff[0])
    record['iterator_gap'] = dict(frame=frame, symbol=sym.name, target_sha256=sha(target),
                                       source_sha256=sha(body), nonfield_differences=diff)
    return code, record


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
    for slot, name in [(MEMCMP, 'memcmp'), (0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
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

    for path in [HERE / 'rows.rs', HERE / 'diagnostic.rs', HERE / 'entry.rs', BASE / 'entry.rs', BASE / 'driver.rs', BASE / 'census.py', c.PRIOR, c.nested.PRIOR]:
        print(path, sha(path.read_bytes()))
    blob, rows = b'', []
    for a, (cfg, _, rejected, _) in TARGETS.items():
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            first, second = [compare(build(Path(tmp) / part, cfg), frames, read, decoder, text, a)
                             for part in ('first', 'second')]
            if not (first == second):
                raise AssertionError()
            control = build(Path(tmp) / 'control', cfg, True)
            bad, = [v[0][2].data() for k, v in control.items() if c.is_root(k, a)]
            print('direct construction control', cfg, len(bad), sha(bad))
            if not (len(bad) == rejected):
                raise AssertionError()
            if not (not c.prior.equal(a, read(a, len(first[0])), bad, first[1]['relocations'], first[1]['destinations'])):
                raise AssertionError()
            if not (bad != first[0]):
                raise AssertionError()
        code, row = first
        row['source_offset'] = len(blob)
        blob += code
        rows.append(row)
        print('two builds agree', cfg, row['raw_equal'], '/', len(code), 'raw')
    if not (set(MATCHES) == {r['start'] for row in rows for r in [row, *row['helpers']]
                            if r['status'] == 'relocation-qualified'}):
        raise AssertionError()
    if not (set(GAPS) == {r["start"] for row in rows for r in row["helpers"] if r["status"] == "unmatched"}):
        raise AssertionError()
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
