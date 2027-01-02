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
WINDOW_PREFIX = 'node115-foundation-priority-insert-'
TARGETS = {
    0x4dbe910: ('priority', 'descending u32 priority, u64 identifier and slot', 1190,
                [(0x5911890, 0x5911a67), (0x5911b30, 0x5911d07)]),
}
SLOTS = {
    0x649a498: 0x430444,
    0x649a4b0: 0x4344f8,
    0x649a4c8: 0x4344f8,
    0x649a4e0: 0x4344f8,
    0x649a4f8: 0x4344f8,
    0x649a540: 0x4344f8,
    0x649a558: 0x4344f8,
    0x649a570: 0x4344f8,
    0x649a588: 0x4344f8,
    0x649cbf0: 0x4402cd,
    0x649cc08: 0x4402cd,
    0x64b0cf0: 0x44f0e9,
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
    0x64e5440: 0x4f36430,
    0x64e5dc0: 0x57fd200,
    0x64e6778: 0x43bbf00,
    0x64eb6d8: 0x4e9dd50,
}
DATA = {
    0x4585c0, 0x649a498, 0x649a4b0, 0x649a4c8, 0x649a4e0, 0x649a4f8, 0x649a540, 0x649a558,
    0x649a570, 0x649a588, 0x649cbf0, 0x649cc08, 0x64b0cf0, 0x9133ab, 0x913439, 0x913461,
    0x9171a2, 0x9364bb,
}
ROLES = c.ROLES | dict.fromkeys(DATA, 'anon.') | {
    0x5ba3a60: 'spec_from_iter', 0x51da3a0: 'dying_next', 0x57fa600: 'binary_search_by',
    0x5167840: '9from_iter', 0x57ef760: 'insert_mut', 0x51edf20: 'insert_entry',
    0x5ba5be0: 'spec_from_iter', 0x4cba080: 'bulk_push', 0x53ec110: 'insertion_sort_shift_left',
    0x64e5440: 'driftsort_main', 0x4f50460: 'drift4sort', 0x64eb6d8: 'quicksort',
    0x64e5dc0: '4grow', 0x64e6778: 'grow_one', 0x5817e50: 'wrap_copy',
    0x4c5c0a0: 'insert_recursing',
}
GAPS = {
    0x51da3a0: (958, 938),
    0x4cba080: (2218, 1738),
    0x43bbf00: (169, 100),
}
# Source section size, LSDA size and #115 operand targets in relocation order.
MATCHES = {
    0x4dbe910: (1215, 36, [
        0x5ba3a60, 0x51da3a0, 0x57fa600, 0x5167840, 0x57ef760, 0x64df4a0, 0x51da3a0, 0x51edf20,
        0x9171a2, 0x649cc08, 0x64df770, 0x9171a2, 0x649cbf0, 0x64df770, 0x63f0a50, 0x63f0a50,
    ]),
    0x5ba3a60: (641, 64, [
        0x64df498, 0x64df480, 0x51da3a0, 0x51da3a0, 0x5963a10, 0x51da3a0, 0x64df4c0, 0x51da3a0,
        0x64df4a0, 0x63f0a50, 0x64df4c0, 0x51da3a0, 0x63f0a50, 0x64df4c0,
    ]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x5963650: (233, 0, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    0x57fa600: (467, 0, []),
    0x5167840: (413, 28, [
        0x5ba5be0, 0x64df480, 0x4cba080, 0x64df4a0, 0x53ec110, 0x64df490, 0x64e5440, 0x64df4a0,
        0x63f0a50,
    ]),
    0x5ba5be0: (424, 16, [0x64df498, 0x64df480, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x53ec110: (238, 0, []),
    0x4f36430: (272, 20, [
        0x64df498, 0x64df480, 0x4f50460, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50,
    ]),
    0x4f50460: (1806, 0, [0x64eb6d8, 0x64df508, 0x64eb6d8, 0x64eb6d8, 0x64df508, 0x64eb6d8]),
    0x57ef760: (253, 0, [0x64e5dc0, 0x5817e50, 0x5817e50, 0x9364bb, 0x64b0cf0, 0x64df6b8]),
    0x57fd200: (155, 0, [0x64e6778, 0x64df568, 0x64df508]),
    0x5817e50: (725, 0, [
        0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
        0x64df568,
    ]),
    0x51edf20: (290, 0, [0x4c5c0a0, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730]),
    0x4c5c0a0: (2886, 60, [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df480, 0x64df508, 0x64df508,
        0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x64df568, 0x64df568, 0x649a558, 0x64df570,
        0x649a570, 0x64df570, 0x913461, 0x649a588, 0x64df730, 0x64df490, 0x913439, 0x649a540,
        0x64df730, 0x649a558, 0x64df570, 0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8,
        0x64df830, 0x9133ab, 0x649a4c8, 0x64df730, 0x4585c0, 0x649a4e0, 0x64df730, 0x64df4a0,
        0x64df4a0, 0x63f0a50,
    ]),
}

# Isolated import. Reuse the insert packet's checked traversal and registry format.
c.HERE = c.nested.HERE = HERE
c.WINDOW_PREFIX = c.nested.WINDOW_PREFIX = WINDOW_PREFIX
c.MATCHES = c.nested.MATCHES = MATCHES
c.GAPS, c.TARGETS, c.SLOTS, c.DATA, c.ROLES = GAPS, TARGETS, SLOTS, DATA, ROLES
build_delta = c.build_delta


def build(out, cfg, control=False):
    source = HERE / 'rows.rs'
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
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
    sort = next(h for h in record['helpers'] if h['start'] == 0x4f50460)
    callee = SLOTS[0x64eb6d8]
    names = {n for n, d in zip(sort['symbols'], sort['destinations'], strict=True)
             if d == 0x64eb6d8}
    symbol, = names
    if not ('quicksort' in symbol and len(objects[symbol]) == 1):
        raise AssertionError()
    obj, sym, sec = objects[symbol][0]
    extent, first = 1411, 200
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
    record['quicksort_gap'] = dict(frame=frame, symbol=sym.name, target_sha256=sha(target),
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

    for path in [HERE / 'rows.rs', HERE / 'entry.rs', BASE / 'driver.rs', BASE / 'census.py', c.PRIOR, c.nested.PRIOR]:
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
            print('replace control', cfg, len(bad), sha(bad))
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
