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


WINDOW_PREFIX = 'node115-foundation-tagged-rows-'
TARGETS = [0x4db49d0, 0x4db6240]
CALLERS = {
    0x4db49d0: [(0x5988230, 0x59884d4), (0x59b0890, 0x59b0a79), (0x59c1cf0, 0x59c1ee1)],
    0x4db6240: [(0x59800e0, 0x5980313), (0x59aadb0, 0x59aaf99), (0x59ae1b0, 0x59ae3a1)],
}
PANIC, ASSERT, UNWRAP = 0x64df4c0, 0x64df730, 0x64df830
COPY, MOVE = 0x64df508, 0x64df568
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e8190: 0x37027b0, 0x64e5510: 0x36e2240,
         0x64e8150: 0x36fa9f0, 0x64e5208: 0x36f9dd0,
         0x64df588: 0x635a7a0, 0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0,
         0x64df490: 0x141e251, 0x64df480: 0x6355830, ASSERT: 0x1680e60, UNWRAP: 0x1680c10}
SWITCHES = {
    0x4e08ed0: (0x9158f8, 113),
    0x542ad20: (0x923f44, 113),
    0x5b212e0: (0x93da90, 110),
}
BCMP, MEMCMP = 0x64df9f8, 0x64dfb50
MATCHES = {
    0x4e08ed0: (2691, 0, [0x9158f8, 0x4e06990, 0x64df9f8, 0x64df9f8, 0x4e06310, 0x4e08390, 0x4e08540,
                          0x4e071e0, 0x4e0b350, 0x4e09a20, 0x64df9f8, 0x4e0a200, 0x4e04b40, 0x4e08bb0,
                          0x4e09960, 0x4e0b5f0, 0x64df9f8, 0x4e064a0, 0x5240ea0, 0x4e06180, 0x4e07850,
                          0x4e08e40, 0x4e09c00, 0x4e067d0, 0x64df9f8, 0x5429440, 0x5429440, 0x4d3e0c0,
                          0x4e08050, 0x4e081f0, 0x4e07030, 0x4e012e0, 0x4e0b6a0, 0x64df9f8, 0x64df9f8,
                          0x64df9f8, 0x64df9f8]),
    0x542ad20: (3504, 0, [0x923f44, 0x64dfb50, 0x4e02440, 0x64dfb50, 0x4e02940, 0x4e020e0, 0x4e027a0,
                          0x64dfb50, 0x4e01bb0, 0x542f600, 0x5429590, 0x64dfb50, 0x542a900, 0x64dfb50,
                          0x5430240, 0x5432a60, 0x4e01d70, 0x4e02fe0, 0x542f1d0, 0x64dfb50, 0x64dfb50,
                          0x542ac60, 0x4e01f40, 0x4e02600, 0x5432b30, 0x5432b30, 0x5437f20, 0x4e03180,
                          0x4e02e40, 0x542a670, 0x4e02280, 0x542bca0, 0x64dfb50, 0x542bf40, 0x542ff60,
                          0x64dfb50, 0x5430720, 0x64dfb50, 0x64dfb50, 0x64dfb50]),
    0x5b212e0: (817, 40, [0x93da90, 0x64df4a0, 0x5b18db0, 0x5b0d9a0, 0x5b14680, 0x64df4a0, 0x5b13c10,
                          0x5b19ef0, 0x5b250e0, 0x5b22200, 0x64df4a0, 0x5b18210, 0x5b17b30, 0x524e320,
                          0x5b251b0, 0x5b208c0, 0x5b21230, 0x5b140f0, 0x5b1f790, 0x5b19b10, 0x5b14c50,
                          0x64df4a0, 0x5b0a110, 0x5b174b0, 0x64df4a0, 0x5b0c5c0, 0x5b24a50, 0x64df4a0,
                          0x5b199e0, 0x5b17b30, 0x63f0a50, 0x64df4c0]),

    0x4db49d0: (572, 80, [0x4e08ed0, 0x5b212e0, 0x5b12c20, 0x51634b0, FREE, 0x58020c0, 0x53e7af0,
                         0x64e8190, 0x4df2d60, PANIC, 0x5b12c20, PANIC, 0x5b16d00, FREE, RESUME, PANIC,
                         0x4df1d60, RESUME, PANIC]),
    0x51634b0: (405, 52, [0x5ad5590, 0x64df480, 0x4cb6b80, FREE, 0x53e7af0, 0x64df490, 0x64e5510,
                         0x51bc410, PANIC, 0x51bc410, RESUME, PANIC]),
    0x5ad5590: (376, 52, [0x59d1e30, MOVE, 0x5963a10, COPY, 0x59d1e30, PANIC, 0x5b183c0, RESUME, PANIC]),
    0x59d1e30: (242, 40, [0x5954700, 0x594bc90, FREE, 0x594bc90, PANIC, 0x594e900, FREE, RESUME, PANIC]),
    0x594e900: (66, 28, [0x5954700, 0x594bc90, 0x594bc90, RESUME, PANIC]),
    0x5963a10: (142, 0, [0x64df498, 0x5963650, 0x64df498]),
    0x5b183c0: (241, 40, [0x5b212e0, 0x5b12c20, FREE, 0x5b12c20, PANIC, 0x5b16d00, FREE, RESUME, PANIC]),
    0x5b16d00: (66, 28, [0x5b212e0, 0x5b12c20, 0x5b12c20, RESUME, PANIC]),
    0x4cb6b80: (2596, 116, [COPY, COPY, MOVE, 0x4d574e0, 0x64df480, 0x64df480, 0x64df480, COPY, COPY,
                           COPY, COPY, 0x59d1e30, 0x4c33480, 0x4c2aa30, MOVE, MOVE, COPY, COPY, COPY,
                           COPY, MOVE, MOVE, 0x64df490, 0x913338, 0x649a468, ASSERT, 0x64df490, 0x4585c0,
                           0x649a4e0, ASSERT, 0x913518, 0x649a5d0, ASSERT, 0x64df490, 0x649a4f8, UNWRAP,
                           0x4c2aa30, PANIC, 0x4c2e0a0, PANIC, FREE, 0x4c2aa30, 0x4c33480, PANIC,
                           0x4c2aa30, 0x4c33480, 0x4c31960, RESUME, PANIC]),
    0x4c2e0a0: (86, 28, [0x4c33480, 0x4c2aa30, 0x4c2aa30, RESUME, PANIC]),
    0x4c31960: (120, 36, [0x59d1e30, 0x4c33480, 0x4c2aa30, 0x4c2aa30, PANIC, 0x4c2e0a0, RESUME, PANIC]),
    0x53e7af0: (283, 20, [COPY, 0x542ad20, 0x542ad20, COPY, RESUME]),
    0x51bc410: (241, 40, [0x5b212e0, 0x5b12c20, FREE, 0x5b12c20, PANIC, 0x5b16d00, FREE, RESUME, PANIC]),
    0x58020c0: (354, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57c09d0, RESUME]),
    0x57c09d0: (143, 0, [MOVE, COPY]),
    0x4df2d60: (92, 12, [0x585dd60, FREE, FREE, RESUME]),
    0x585dd60: (406, 72, [0x57e2cc0, 0x57da120, 0x57e2cc0, 0x57da120, 0x57da120, PANIC, 0x57dc360, PANIC,
                         0x57da120, PANIC, 0x57dc360, 0x57e1370, RESUME, PANIC, PANIC]),
    0x57dc360: (66, 28, [0x57e2cc0, 0x57da120, 0x57da120, RESUME, PANIC]),
    0x57e1370: (151, 36, [0x57e2cc0, 0x57da120, 0x57da120, PANIC, 0x57dc360, RESUME, PANIC]),
    0x4df1d60: (241, 40, [0x5b212e0, 0x5b12c20, FREE, 0x5b12c20, PANIC, 0x5b16d00, FREE, RESUME, PANIC]),
    0x4db6240: (356, 56, [0x515fb50, 0x5806b90, 0x5b4e850, FREE, 0x64e8150, 0x4df26d0, PANIC, FREE,
                         RESUME, 0x4df39c0, RESUME, PANIC]),
    0x515fb50: (389, 48, [0x5add0f0, 0x64df480, 0x4d08d80, FREE, 0x64e5208, 0x64df490, 0x51bd1d0, PANIC,
                         0x51bd1d0, RESUME, PANIC]),
    0x5add0f0: (376, 52, [0x59d1f30, MOVE, 0x5963a10, COPY, 0x59d1f30, PANIC, 0x5b19560, RESUME, PANIC]),
    0x59d1f30: (194, 28, [0x594f690, FREE, 0x594f690, FREE, RESUME, PANIC]),
    0x5b19560: (194, 28, [0x5b17d00, FREE, 0x5b17d00, FREE, RESUME, PANIC]),
    0x51bd1d0: (194, 28, [0x5b17d00, FREE, 0x5b17d00, FREE, RESUME, PANIC]),
    0x5806b90: (354, 20, [COPY, COPY, MOVE, 0x64df588, 0x64df498, FREE, 0x57be670, RESUME]),
    0x57be670: (143, 0, [MOVE, COPY]),
    0x5b4e850: (119, 24, [0x5b17d00, 0x5b17d00, RESUME, PANIC]),
    0x4df26d0: (194, 28, [0x5b17d00, FREE, 0x5b17d00, FREE, RESUME, PANIC]),
    0x4df39c0: (92, 12, [0x585d3d0, FREE, FREE, RESUME]),
    0x585d3d0: (281, 48, [0x57dd370, 0x57dd370, 0x57dd370, PANIC, 0x57dd370, 0x57e1510, RESUME, PANIC,
                         PANIC]),
    0x57e1510: (103, 24, [0x57dd370, 0x57dd370, RESUME, PANIC]),
}
GAPS = {0x5b12c20, 0x5954700, 0x594bc90, 0x5963650, 0x4d574e0, 0x4c33480,
        0x4c2aa30, 0x36e2240, 0x37027b0, 0x57e2cc0, 0x57da120, 0x594f690, 0x5b17d00,
        0x4d08d80, 0x36f9dd0, 0x36fa9f0, 0x57dd370}
ROLES = {
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume',
    COPY: 'memcpy', MOVE: 'memmove', 0x64df588: '_rjem_realloc',
    0x64df498: 'handle_error', 0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error',
    ASSERT: 'panicking5panic', UNWRAP: 'unwrap_failed',
    0x4e08ed0: 'PartialEq2eq',
    **dict.fromkeys((0x5b212e0, 0x5954700, 0x4c33480, 0x57e2cc0), '16VoteGlobalAction'),
    **dict.fromkeys((0x5b12c20, 0x594bc90, 0x4c2aa30, 0x57da120), '4rows4Pair'),
    **dict.fromkeys((0x51634b0, 0x515fb50), '8BTreeMap'),
    **dict.fromkeys((0x58020c0, 0x5806b90), 'shrink_to'),
    0x53e7af0: 'insertion_sort_shift_left',
    **dict.fromkeys((0x64e8190, 0x64e5510, 0x64e8150, 0x64e5208), 'driftsort_main'),
    **dict.fromkeys((0x4df2d60, 0x585dd60, 0x57e1370, 0x4df39c0, 0x585d3d0, 0x57e1510), 'vec_deque'),
    **dict.fromkeys((0x5b16d00, 0x594e900, 0x4c2e0a0, 0x57dc360), 'drop_in_place'),
    **dict.fromkeys((0x4df1d60, 0x51bc410, 0x5b183c0, 0x4df26d0, 0x51bd1d0, 0x5b19560), '3vec3Vec'),
    **dict.fromkeys((0x5ad5590, 0x5add0f0), 'spec_from_iter'),
    **dict.fromkeys((0x4cb6b80, 0x4d08d80), '6append'),
    **dict.fromkeys((0x59d1e30, 0x59d1f30), '8IntoIter'),
    0x5963a10: 'do_reserve',
    0x5963650: 'finish_grow',
    **dict.fromkeys((0x4d574e0, 0x4c31960), 'DedupSortedIter'),
    0x542ad20: '3Ord3cmp',
    **dict.fromkeys((0x57c09d0, 0x57be670), '5Guard'),
    0x5b4e850: '3vec',
    **dict.fromkeys((0x594f690, 0x5b17d00, 0x57dd370), 'drop_in_placeTu'),
}
nested.HERE, nested.WINDOW_PREFIX, nested.MATCHES = HERE, WINDOW_PREFIX, MATCHES
build_delta = nested.build_delta


def unwind(obj, sym, frame, read):
    # The vote comparisons exceed the nested packet's 256-byte FDE read.
    def full_record(address, size):
        if address == frame['fde']:
            length = int.from_bytes(read(address, 4), 'little')
            if not (12 <= length < 4096):
                raise AssertionError()
            size = length + 4
        return read(address, size)

    return nested.unwind(obj, sym, frame, full_record)


def build(out, cfg=None):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
            '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16',
            '--out-dir', out, '-Csymbol-mangling-version=v0']
    run(rust + ['--crate-type=lib', '-Clinker-plugin-lto', '--crate-name=base_types',
                HERE.parent / 'RE-001-node115-alt-vote-ordering/base-types/src/lib.rs'])
    rust += ['--extern', f'base_types={out}/libbase_types.rlib', '-L', out]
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


def referent(obj, reloc):
    return obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])


def check_data(obj, reloc, dest, dyn, read):
    ref = referent(obj, reloc)
    sec = obj.get_section(ref['st_shndx'])
    data = sec.data()[ref['st_value']:]
    if dest < 0x1000000:
        if not (len(data) >= 20 and data == read(dest, len(data))):
            raise AssertionError()
        print('  literal', hex(dest), data)
        return
    if not (len(data) == 24 and data[8:] == read(dest+8, 16)):
        raise AssertionError()
    ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not ((ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 1, 0)):
        raise AssertionError()
    file = referent(obj, ptr)
    n = int.from_bytes(data[8:16], 'little')
    path = obj.get_section(file['st_shndx']).data()[file['st_value']:][:n]
    r = dyn[dest]
    if not (r['r_info_type'] == 8 and not r['r_info_sym']):
        raise AssertionError()
    if not (path == read(r['r_addend'], n)):
        raise AssertionError()
    print('  Location', hex(dest), hex(r['r_addend']), path, data[16:].hex())


def switch_table(obj, sec, symbol, addr, read, decoder):
    table, count = SWITCHES[addr]
    words = obj.get_section(symbol['st_shndx'])
    if not (symbol['st_value'] == 0 and words.data() == bytes(count*4)):
        raise AssertionError()
    entries = obj.get_section_by_name('.rela'+words.name)
    result = []
    for i, r in enumerate(entries.iter_relocations()):
        ref = referent(obj, r)
        if not ((r['r_offset'], r['r_info_type']) == (4*i, 2)):
            raise AssertionError()
        if not (obj.get_section(ref['st_shndx']).name == sec.name):
            raise AssertionError()
        result.append(ref['st_value'] + r['r_addend'] - 4*i)
    if not (len(result) == count):
        raise AssertionError()
    starts = {i.address for i in decoder.disasm(sec.data(), 0)}
    if not (set(result) <= starts):
        raise AssertionError()
    raw = struct.pack(f'<{count}i', *(addr+x-table for x in result))
    if not (read(table, len(raw)) == raw):
        raise AssertionError()
    print('switch table', hex(table), count, 'entries', len(set(result)), 'blocks', sha(raw))
    return dict(start=table, offsets=result, sha256=sha(raw))


def trace(objects, frames, read, decoder, text, dyn):
    roots = [k for k in objects if '16from_unique_rows' in k]
    if not (len(roots) == 2):
        raise AssertionError()
    bindings = {}
    rows = {}
    for addr, tag in zip(TARGETS, ('16VoteGlobalAction', '5Outer')):
        name, = [k for k in roots if tag in k]
        bindings[addr], = objects[name]
        for start, site in CALLERS[addr]:
            if not (start <= site <= frames[start]['end'] - 5):
                raise AssertionError()
            ins = {i.address: i for i in decoder.disasm(read(start, site+5-start), start)}[site]
            if not (ins.bytes[0] == 0xe8 and rel(ins.bytes, 1, site)+4 == addr):
                raise AssertionError()
            print('caller', hex(start), hex(site), ins.bytes.hex(), '->', hex(addr))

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
        expected = [(9 if d in SLOTS or d in (COPY, MOVE) else 4 if d in ROLES else 2, ROLES.get(d, "anon"), d) for d in dests]
        if addr in SWITCHES:
            # Bound this comparison at the three vote dispatchers. Preserve
            # child symbol names and target VAs without claiming their bodies.
            if not (dests[0] == SWITCHES[addr][0]):
                raise AssertionError()
            imports = {BCMP: 'bcmp', MEMCMP: 'memcmp', FREE: '_rjem_sdallocx',
                       RESUME: '_Unwind_Resume', PANIC: 'panic_in_cleanup'}
            expected = [(2 if not i else 9 if d in SLOTS or d in (BCMP, MEMCMP) else 4,
                         'VoteGlobalAction' if not i else imports.get(d, '_R'), d)
                        for i, d in enumerate(dests)]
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
                if not (ins.bytes[:-4] in (bytes.fromhex("4c8b35"), bytes.fromhex("488b05"), b'\x48\x8b\x2d', b'\x48\x8b\x1d', b'\xff\x15', b'\xff\x25', b'\x4c\x8b\x25', b'\x4c\x8b\x3d', b'\x4c\x8b\x2d')):
                    raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), ROLES.get(d, 'data'), '->', hex(d))
            if addr in SWITCHES:
                if f['kind'] == 2:
                    reloc = next(obj.get_section_by_name('.rela'+sec.name).iter_relocations())
                    row['switch'] = switch_table(obj, sec, referent(obj, reloc), addr, read, decoder)
                continue
            if d in (ASSERT, UNWRAP, COPY, MOVE, RESUME, FREE, PANIC, 0x64df588, 0x64df498, 0x64df480, 0x64df490):
                continue
            va = SLOTS.get(d, d)
            n = n.removeprefix('.text.')
            # ThinLTO may leave identical local names in distinct CGUs.
            # Follow the actual section symbol when this edge is local.
            reloc = next(r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                         if r['r_offset'] == f['offset'])
            if f['kind'] == 2:
                check_data(obj, reloc, d, dyn, read)
                continue
            ref = obj.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            if ref['st_shndx'] == 'SHN_UNDEF':
                body, = [v for v in objects[n] if v[1]['st_info']['bind'] != 'STB_LOCAL']
            else:
                body, = [v for v in objects[n] if v[0] is obj and
                         v[1]['st_shndx'] == ref['st_shndx']]
            if not body[2].name.endswith('.' + body[1].name):
                body, = [v for v in objects[body[2].name[6:]] if v[0] is body[0]
                         and v[1]['st_shndx'] == body[1]['st_shndx']]
            if not (bindings.setdefault(va, body) == body):
                raise AssertionError(hex(va))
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

    for addr in TARGETS:
        visit(addr)
    if not (set(rows) == MATCHES.keys() | GAPS):
        raise AssertionError()
    blob = b''
    records = []
    for addr, label in zip(TARGETS, ('VoteGlobalAction and paired maps, 304-byte row',
                                     'unit key with optional vote and map, 272-byte row')):
        row = rows.pop(addr)
        row.update(source_offset=len(blob), callers=CALLERS[addr], method=label)
        records.append(row)
        blob += bindings[addr][2].data()
    return blob, records, list(rows.values())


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
    for slot, name in [(COPY, 'memcpy'), (MOVE, 'memmove'), (BCMP, 'bcmp'), (MEMCMP, 'memcmp')]:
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
        first, second = [trace(build(Path(tmp) / part), frames, read, decoder, text, dyn)
                         for part in ('first', 'second')]
        wrong = build(Path(tmp) / 'ring', 'ring')
        lengths = sorted(v[0][2].data_size for k, v in wrong.items() if '16from_unique_rows' in k)
        print('allow ring for large rows, lengths', lengths)
        if not (len(lengths) == 2 and not set(lengths).intersection({356, 572})):
            raise AssertionError()
    if not (first == second):
        raise AssertionError()
    blob, rows, helpers = first
    for r in rows:
        print('two builds agree', hex(r['start']), r['raw_equal'], '/', r['source_length'], 'raw')
    doc = json.dumps(dict(target_sha256=SHA, records=rows, helpers=helpers), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
