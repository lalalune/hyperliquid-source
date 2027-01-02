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


WINDOW_PREFIX = 'node115-foundation-keyed-insert-'
TARGETS = {
    0x4dd1ce0: ('heartbeat', '20-byte key and three words', 1362, [(0x5a71730, 0x5a718be)]),
    0x4dd26f0: ('digest', '32-byte key and nine words', 1460,
                [(0x537aa60, 0x537b342), (0x537b870, 0x537c152)]),
    0x4dd37f0: ('flag', '20-byte key and word plus bool', 1302,
                [(0x50a57e0, 0x50a5985), (0x50a5a00, 0x50a5ba5)]),
}
MAP = 'RE-001-node115-foundation-l1map-insert-'
MEMCMP, COPY, MOVE = 0x64dfb50, 0x64df508, 0x64df568
SLOTS = {
    FREE: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
    0x64df490: 0x141e251, 0x64df480: 0x6355830, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10,
    0x64df570: 0x16817e0, 0x64df6b8: 0x1680e80, 0x64df770: 0x1680bd0,
    0x64ebaf0: 0x4f40300, 0x64e59f0: 0x36e8bf0, 0x64e5250: 0x4f436e0,
    0x64ebd80: 0x57fe3c0, 0x64e5e58: 0x455cf50, 0x64e5e78: 0x57fdf60,
    0x649cc08: 0x4402cd, 0x64b0cf0: 0x44f0e9, 0x649a498: 0x430444,
    **dict.fromkeys((0x649a468, 0x649a4b0, 0x649a4c8, 0x649a4e0, 0x649a4f8, 0x649a540,
                     0x649a558, 0x649a570, 0x649a588, 0x649a5d0), 0x4344f8),
}
ROLES = {
    FREE: '_rjem_sdallocx', RESUME: '_Unwind_Resume', 0x64df4c0: 'panic_in_cleanup',
    MEMCMP: 'memcmp', COPY: 'memcpy', MOVE: 'memmove', 0x64df498: 'handle_error',
    0x64df490: 'handle_alloc_error', 0x64df480: '_rjem_malloc', 0x64df730: 'panic',
    0x64df830: 'unwrap_failed', 0x64df570: 'slice_index_fail', 0x64df6b8: 'panic_fmt',
    0x64df770: 'expect_failed', 0x5963a10: 'do_reserve_and_handle',
    **dict.fromkeys((0x64ebaf0, 0x64e59f0, 0x64e5250), 'driftsort_main'),
    **dict.fromkeys((0x64ebd80, 0x64e5e58, 0x64e5e78), '4grow'),
    **dict.fromkeys((0x51dcf80, 0x51dfbc0, 0x51e8020), 'dying_next'),
}
DATA = {0x9171a2, 0x9364bb, 0x4585c0, 0x913338, 0x913518, 0x913461, 0x913439, 0x9133ab}
DATA.update(d for d in SLOTS if d < 0x64df000)
ROLES.update(dict.fromkeys(DATA, 'anon.'))

# ELF VAs, source FUNC lengths, source LSDA lengths and target operand destinations in object order.
MATCHES = {
    0x4dd1ce0: (1361, 36, [0x5b84dd0, 0x51dcf80, 0x57f6cd0, 0x5156cd0, 0x57ef650, 0x64df4a0, 0x51dcf80,
                           0x64dfb50, 0x51f0340, 0x9171a2, 0x649cc08, 0x64df770, 0x63f0a50, 0x63f0a50]),
    0x5b84dd0: (705, 64, [0x64df498, 0x64df480, 0x51dcf80, 0x51dcf80, 0x5963a10, 0x51dcf80, 0x64df4c0,
                          0x51dcf80, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x51dcf80, 0x63f0a50, 0x64df4c0]),
    0x57f6cd0: (509, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x5156cd0: (421, 28, [0x5b9f030, 0x64df480, 0x4cf3630, 0x64df4a0, 0x53e6300, 0x64df490, 0x64ebaf0,
                          0x64df4a0, 0x63f0a50]),
    0x5b9f030: (466, 16, [0x64df498, 0x64df480, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4cf3630: (2751, 56, [0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df568, 0x64df568, 0x64df508,
                           0x64df568, 0x64df508, 0x64df490, 0x913338, 0x649a468, 0x64df730, 0x64df490,
                           0x4585c0, 0x649a4e0, 0x64df730, 0x913518, 0x649a5d0, 0x64df730, 0x64df490,
                           0x649a4f8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x53e6300: (304, 0, [0x64dfb50]),
    0x57ef650: (261, 0, [0x64ebd80, 0x5814a30, 0x5814a30, 0x9364bb, 0x64b0cf0, 0x64df6b8]),
    0x5814a30: (758, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                         0x64df568, 0x64df568]),
    0x51f0340: (322, 0, [0x4c67b80, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730]),
    0x4c67b80: (3298, 60, [0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df480, 0x64df508,
                           0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x649a558,
                           0x64df570, 0x649a570, 0x64df570, 0x913461, 0x649a588, 0x64df730, 0x64df490,
                           0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570, 0x64df490, 0x649a498,
                           0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x9133ab, 0x649a4c8, 0x64df730,
                           0x4585c0, 0x649a4e0, 0x64df730, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4dd26f0: (1449, 36, [0x5b83590, 0x51dfbc0, 0x57f39d0, 0x516dae0, 0x57ed4b0, 0x64df4a0, 0x51dfbc0,
                           0x64dfb50, 0x51efd90, 0x9171a2, 0x649cc08, 0x64df770, 0x63f0a50, 0x63f0a50]),
    0x5b83590: (801, 64, [0x64df498, 0x64df480, 0x51dfbc0, 0x51dfbc0, 0x5963a10, 0x51dfbc0, 0x64df4c0,
                          0x51dfbc0, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x51dfbc0, 0x63f0a50, 0x64df4c0]),
    0x57f39d0: (455, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x516dae0: (416, 28, [0x5ba4c50, 0x64df480, 0x4cb11a0, 0x64df4a0, 0x53eaa90, 0x64df490, 0x64e59f0,
                          0x64df4a0, 0x63f0a50]),
    0x5ba4c50: (530, 16, [0x64df498, 0x64df480, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4cb11a0: (3443, 56, [0x64df508, 0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df568, 0x64df568,
                           0x64df508, 0x64df568, 0x64df508, 0x64df490, 0x913338, 0x649a468, 0x64df730,
                           0x64df490, 0x4585c0, 0x649a4e0, 0x64df730, 0x913518, 0x649a5d0, 0x64df730,
                           0x64df490, 0x649a4f8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x53eaa90: (417, 0, [0x64dfb50]),
    0x57ed4b0: (289, 0, [0x64e5e58, 0x5810e10, 0x5810e10, 0x9364bb, 0x64b0cf0, 0x64df6b8]),
    0x5810e10: (566, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                         0x64df568, 0x64df568]),
    0x51efd90: (376, 0, [0x4c724c0, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730]),
    0x4c724c0: (3999, 60, [0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df480, 0x64df508,
                           0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x64df568, 0x649a558,
                           0x64df570, 0x649a570, 0x64df570, 0x913461, 0x649a588, 0x64df730, 0x64df490,
                           0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570, 0x64df490, 0x649a498,
                           0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x9133ab, 0x649a4c8, 0x64df730,
                           0x4585c0, 0x649a4e0, 0x64df730, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4dd37f0: (1308, 36, [0x5b6e910, 0x51e8020, 0x57f8390, 0x516bfa0, 0x57efaa0, 0x64df4a0, 0x51e8020,
                           0x64dfb50, 0x51f19e0, 0x9171a2, 0x649cc08, 0x64df770, 0x63f0a50, 0x63f0a50]),
    0x5b6e910: (673, 64, [0x64df498, 0x64df480, 0x51e8020, 0x51e8020, 0x5963a10, 0x51e8020, 0x64df4c0,
                          0x51e8020, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x51e8020, 0x63f0a50, 0x64df4c0]),
    0x57f8390: (492, 0, [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x516bfa0: (412, 28, [0x5b872d0, 0x64df480, 0x4cd8520, 0x64df4a0, 0x53e9120, 0x64df490, 0x64e5250,
                          0x64df4a0, 0x63f0a50]),
    0x5b872d0: (450, 16, [0x64df498, 0x64df480, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x4cd8520: (2477, 52, [0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df568, 0x64df568, 0x64df508,
                           0x64df508, 0x64df568, 0x64df508, 0x64df490, 0x913338, 0x649a468, 0x64df730,
                           0x913518, 0x649a5d0, 0x64df730, 0x64df490, 0x4585c0, 0x649a4e0, 0x64df730,
                           0x64df490, 0x649a4f8, 0x64df830, 0x64df4a0, 0x64df4a0, 0x63f0a50]),
    0x53e9120: (286, 0, [0x64dfb50]),
    0x57efaa0: (261, 0, [0x64e5e78, 0x5818710, 0x5818710, 0x9364bb, 0x64b0cf0, 0x64df6b8]),
    0x5818710: (725, 0, [0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568, 0x64df568,
                         0x64df568, 0x64df568]),
    0x51f19e0: (330, 0, [0x4c5fdb0, 0x64df480, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730]),
    0x4c5fdb0: (3187, 60, [0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480,
                           0x64df508, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480,
                           0x64df568, 0x649a558, 0x64df570, 0x649a570, 0x64df570, 0x913461, 0x649a588,
                           0x64df730, 0x64df490, 0x913439, 0x649a540, 0x64df730, 0x649a558, 0x64df570,
                           0x64df490, 0x649a498, 0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x9133ab,
                           0x649a4c8, 0x64df730, 0x4585c0, 0x649a4e0, 0x64df730, 0x64df4a0, 0x64df4a0,
                           0x63f0a50]),
}

for a in TARGETS:
    vec, dying, search, tree, ring, _, _, _, vacant, *_ = MATCHES[a][2]
    rows, _, bulk, _, sort, *_ = MATCHES[tree][2]
    ROLES.update({vec: 'spec_from_iter', search: 'binary_search_by', tree: '8BTreeMap',
                  ring: 'insert_mut', vacant: 'insert_entry', rows: 'spec_from_iter',
                  bulk: 'bulk_push', sort: 'insertion_sort_shift_left',
                  MATCHES[ring][2][1]: 'wrap_copy', MATCHES[vacant][2][0]: 'insert_recursing'})
nested.HERE, nested.WINDOW_PREFIX, nested.MATCHES = HERE, WINDOW_PREFIX, MATCHES


def build_delta(records, bodies_sha, census_sha):
    delta = nested.build_delta(records, bodies_sha, census_sha)
    for w, r in zip(delta['windows'], records, strict=True):
        w['label'] = 'L1Map::insert ' + r['method'] + ' (layout witness)'
    return delta


def check_data(obj, ref, d, read, objects):
    if ref['st_shndx'] == 'SHN_UNDEF':
        obj, ref, _ = objects[ref.name][0]
    sec = obj.get_section(ref['st_shndx'])
    raw = sec.data()[ref['st_value']:]
    if d not in SLOTS:
        if not (raw and raw == read(d, len(raw))):
            raise AssertionError((hex(d), raw[:40]))
        print('  literal', hex(d), len(raw), sha(raw))
        return
    if not (len(raw) == 24 and raw == bytes(8) + read(d+8, 16)):
        raise AssertionError()
    r, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not ((r['r_offset'], r['r_info_type']) == (0, 1)):
        raise AssertionError()
    path = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    size, line, column = struct.unpack('<QII', raw[8:])
    start = path['st_value'] + r['r_addend']
    if path['st_shndx'] == 'SHN_UNDEF':
        obj, path, _ = objects[path.name][0]
        start += path['st_value']
    value = obj.get_section(path['st_shndx']).data()[start:start+size]
    if not (value == read(SLOTS[d], size)):
        raise AssertionError()
    if d == 0x649cc08:
        if not ((value, line, column) == (b'base/src/l1_map/entry.rs', 64, 17)):
            raise AssertionError()
    print('  location', hex(d), value, line, column)


def build(out, cfg, control=False):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    name = MAP + ('calls' if control else 'inlined')
    rust += ['--cfg', cfg, '--remap-path-prefix', str(HERE / '..' / name) + '=base']
    if control:
        rust += ['--cfg', 'control']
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
            if not isinstance(sym['st_shndx'], int) or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            if sym['st_info']['type'] == 'STT_FUNC':
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def trace(objects, frames, read, decoder, text, root_va):
    _, label, _, callers = TARGETS[root_va]
    root, = [name for name in objects if '5L1Map' in name and '6insert' in name]
    root_body, = objects[root]
    bindings = {root_va: root_body}
    rows = {}
    for start, site in callers:
        if not (start <= site <= frames[start]['end'] - 5):
            raise AssertionError()
        ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
        if not (ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == root_va):
            raise AssertionError()
        print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(root_va))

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
        expected = [(2 if d in DATA else 9 if d in SLOTS or d in (COPY, MOVE, MEMCMP) else 4, ROLES[d], d) for d in dests]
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
                if not ('rip' in ins.op_str and ins.mnemonic in ('mov', 'call', 'jmp')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES[d], '->', hex(d))
            if d not in DATA and d not in MATCHES and d not in (0x51dcf80, 0x51dfbc0, 0x51e8020):
                continue
            va = SLOTS.get(d, d)
            n = n.removeprefix('.text.')
            # ThinLTO may leave identical local names in distinct CGUs.
            # Follow the actual section symbol when this edge is local.
            reloc = next(r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                         if r['r_offset'] == f['offset'])
            ref = obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            if d in DATA:
                check_data(obj, ref, d, read, objects)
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
                   relocations=fields, unwind=nested.unwind(obj, sym, frame, read))
        print('  outside fields equal', length-4*len(fields), 'rejected short, long and', length, 'bit flips')
        for va in children:
            visit(va)

    visit(root_va)
    if not (len(rows) == 12):
        raise AssertionError()
    main = rows.pop(root_va)
    main.update(callers=callers, method=label, helpers=list(rows.values()))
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

    for path in [HERE / 'rows.rs', nested.DRIVER, PRIOR, nested.PRIOR] + [
            HERE.parent / (MAP + mode) / 'src/l1_map' / file
            for mode in ('inlined', 'calls') for file in ('mod.rs', 'entry.rs')]:
        print(path, sha(path.read_bytes()))
    blob, rows = b'', []
    for a, (cfg, _, rejected, _) in TARGETS.items():
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            first, second = [trace(build(Path(tmp) / part, cfg), frames, read, decoder, text, a)
                             for part in ('first', 'second')]
            if not (first == second):
                raise AssertionError()
            control = build(Path(tmp) / 'control', cfg, True)
            bad, = [v[0][2].data() for k, v in control.items() if '5L1Map' in k and '6insert' in k]
            print('alternate vacant path', cfg, len(bad), sha(bad))
            if not (len(bad) == rejected != len(first[0])):
                raise AssertionError()
        code, row = first
        row['source_offset'] = len(blob)
        blob += code
        rows.append(row)
        print('two builds agree', cfg, row['raw_equal'], '/', len(code), 'raw')
    if not (set(MATCHES) == {r['start'] for row in rows for r in [row, *row['helpers']]
                            if r['status'] == 'relocation-qualified'}):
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
