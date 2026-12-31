#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-007 #3916. Static checks for three #115 MarginTable Vec writers."""
from functools import cache
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from fde_extents import eh_frame_records, uleb

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
CRATE = ROOT / 'src/node115-risk-margin-table-serde'
OLD = ROOT / 'research/work-items/RE-007-risk-margin-vec-writer'
SIZE = 1263
LOCATION = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs'
UNWIND = 0x63f0a50
GOT = {0x64df480: 0x6355830, 0x64df508: 'memcpy', 0x64df4a0: 0x635de30,
       0x64df830: 0x1680c10, 0x64df498: 0x141e264, 0x64df4c0: 0x1680cab}
# Each column is one writer, in ascending original ELF virtual address order.
STARTS = (0x274e900, 0x38b60e0, 0x4d71b30)
PAIRS = (0x2290d80, 0x41c4830, 0x53128d0)
TIERS = (0x274f300, 0x38b66d0, 0x4d724b0)
SEQUENCES = (0x224a250, 0x4143450, 0x52d0cb0)
UINT = (0x25e9f10, 0x3d51450, 0x57cfd20)
RESERVE = (0x231e050, 0x43bd910, 0x5963a10)
MAP_LOC = (0x64304c0, 0x646f278, 0x64a3eb8)
DROP = (0x2782670, 0x38fbf20, 0x4dfa0b0)
LSDA = (0x233098, 0x2cfe10, 0x375f6c)
# Keyed by RELA offset. Check the actual object symbol, not just call-site bytes.
FIELDS = {
    44: (0x64df480, '_rjem_malloc'), 71: (0x64df508, 'memcpy'),
    111: ((0x2466d20, 0x3921d90, 0x5221270), '8BTreeMap', '13clone_subtree', '10MarginTier'),
    153: ((0x24ebd00, 0x458a390, 0x5838020), '8VecDeque', '10MarginTier', '5Clone5clone'),
    291: (0x3d70fd0, '15MarginTierSerde', '13L1MapIntoIter', '9from_iter'),
    516: ((0x25e8bf0, 0x41c6610, 0x57cf5d0), '3rmp6encode3str9write_str', '5alloc3vec3Vech'),
    629: (SEQUENCES, '9rmp_serde6encode', '11collect_seq', '15MarginTierSerde'),
    716: (0x456030,), 743: (UINT, '3rmp6encode4uint10write_uint', '5alloc3vec3Vech'),
    1030: (MAP_LOC,), 1036: (0x64df830, '4core6option13unwrap_failed'),
    1206: (0x64df498, '5alloc7raw_vec12handle_error'),
    1221: (DROP, '13drop_in_place', '16MarginTableSerde'),
    **{p: (RESERVE, '5alloc7raw_vec', '21do_reserve_and_handle') for p in
       (386, 936, 970, 1008, 1062, 1100, 1139, 1177)},
    **{p: (0x64df4a0, '_rjem_sdallocx') for p in (803, 834, 1251)},
    **{p: (UNWIND, '_Unwind_Resume') for p in (1229, 1259)},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, 0)}
    require(sum(i.size for i in ins.values()) == len(code), 'partial decode')
    return ins


def flip(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos+1:]


def reject(expected, fn, *args):
    try:
        fn(*args)
    except ValueError as err:
        require(str(err) == expected, f'wrong rejection: {err}')
    else:
        raise ValueError('accepted mutation: ' + expected)


def pc_ref(ins, base):
    if ins.mnemonic == 'call' and ins.operands[0].type == capstone.CS_OP_IMM:
        return base + ins.operands[0].imm
    require(any(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                for op in ins.operands), 'RIP operand')
    return base + ins.address + ins.size + ins.disp


def edges(code, base, expected):
    calls = {i.address: pc_ref(i, base) for i in decode(code).values()
             if i.mnemonic == 'call' or any(op.type == capstone.CS_OP_MEM and
                 op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands)}
    require(calls == expected, 'call or data edge')
    return {str(pos): hex(addr) for pos, addr in calls.items()}


def chain(index, body, read):
    a, seq, tier = PAIRS[index], SEQUENCES[index], TIERS[index]
    arr = (0x25e7c10, 0x3d50540, 0x57cee80)[index]
    uint, reserve = UINT[index], RESERVE[index]
    key = (0x5f6db0, 0x7a05e3, 0x9169fd)[index]
    require(read(key, 21) == b'maintenance_deduction', 'tier key')
    specs = [
        (a, 320, {83: arr, 183: uint, 209: STARTS[index],
                  232: (0x22999e0, 0x41d4150, 0x5325140)[index], 306: reserve}),
        (seq, 844, {131: arr, **dict.fromkeys([200, 249, 509, 555], tier),
                    326: (0x227e1b0, 0x41acd70, 0x5306d60)[index], 373: 0x64df480,
                    711: 0x64df4a0, 775: (0x642c1e0, 0x6481ff8, 0x64a46c8)[index],
                    782: 0x64df520, 800: 0x64df498, 830: 0x64df4a0, 839: UNWIND}),
        (tier, 690, {157: uint, 268: uint, 334: key, 378: uint,
                     **dict.fromkeys([453, 486, 526, 563, 599, 636, 672], reserve)}),
        (DROP[index], 56, {18: 0x64df4a0, 48: 0x64df4a0}),
    ]
    result = {}
    for va, size, refs in specs:
        code = body(va, size)
        ins = decode(code)
        if va == a:
            require(code[173:177] == bytes.fromhex('418b1424') and
                    code[222:224] == b'\x75\x21', 'pair key or failure')
        bound = edges(code, va, refs)
        for pos in refs:
            reject('call or data edge', edges, flip(code, pos + ins[pos].size - 1), va, refs)
        result[hex(va)] = dict(size=size, sha256=sha(code), edges=bound)
        print('neighbor', hex(va), size, sha(code), bound)
    return result


def lsda(table, collector=False):
    if collector:
        require(len(table) == 68 and table[:5] == bytes.fromhex('ff9b3d0139') and
                table[62:] == bytes.fromhex('7f0000000000'), 'LSDA header')
        pos, end = 5, 62
    else:
        require(len(table) == 44 and table[:4] == bytes.fromhex('ffff0128'), 'LSDA header')
        pos, end = 4, len(table)
    rows = []
    while pos < end:
        row = []
        for _ in range(4):
            arg, pos = uleb(table, pos, len(table))
            row.append(arg)
        rows.append(row)
    require(pos == end, 'LSDA extent')
    if collector:
        require(rows == [[123, 13, 1001, 0], [307, 6, 1067, 0], [313, 391, 0, 0],
                         [704, 15, 1010, 0], [837, 22, 1003, 0], [928, 11, 1005, 0],
                         [1013, 10, 1061, 1], [1023, 47, 0, 0], [1070, 8, 1086, 1],
                         [1078, 14, 0, 0]], 'landing pads')
        return rows
    require(rows == [[0, 107, 0, 0], [107, 50, 1233, 0], [279, 16, 1210, 0],
                     [366, 646, 1212, 0], [1027, 13, 1233, 0], [1042, 139, 1212, 0],
                     [1181, 82, 0, 0]], 'landing pads')
    return rows


def target():
    raw = NODE.read_bytes()
    require(sha(raw) == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(raw))
    cies, fdes = eh_frame_records(raw)
    ranges = {r['start']: r for r in fdes}

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return raw[off:off+size]

    def body(va, size):
        require(ranges[va]['end'] == va + size, 'FDE extent')
        return read(va, size)

    expected = {**GOT, **dict.fromkeys(MAP_LOC, 0x4449e9), 0x64efa28: 0x5cad7b0,
                0x64df520: 0x1681da0}
    for name, checks in [('.rela.dyn', expected), ('.rela.plt', {0x64ee178: '_Unwind_Resume'})]:
        relas = elf.get_section_by_name(name)
        table = elf.get_section(relas['sh_link'])
        slots = {r['r_offset']: r for r in relas.iter_relocations() if r['r_offset'] in checks}
        for va, dest in checks.items():
            rel = slots[va]
            kind, sym, add = rel['r_info_type'], rel['r_info_sym'], rel['r_addend']
            if isinstance(dest, str):
                require(kind == (7 if name == '.rela.plt' else 6) and
                        table.get_symbol(sym).name == dest and add == 0, 'import')
            else:
                require((kind, sym, add) == (8, 0, dest) and
                        (va in MAP_LOC or dest in ranges), 'relative')
            print('dynamic', hex(va), kind, hex(dest) if isinstance(dest, int) else dest)
    require(read(UNWIND, 6) == bytes.fromhex('ff2522d70f00') and
            pc_ref(decode(read(UNWIND, 6))[0], UNWIND) == 0x64ee178, 'unwind stub')
    require(read(0x4449e9, 90) == LOCATION and read(0x456030, 16) == b'collateral_token', 'literals')
    def eh(rec, addr, is_collect):
        require(rec['lsda'] == addr and cies[rec['cie']]['personality_slot'] == 0x64efa28,
                'exception pointers')
        table = read(addr, 68 if is_collect else 44)
        rows = lsda(table, is_collect)
        reject('landing pads', lsda, flip(table, 5 if is_collect else 10), is_collect)
        cie = read(rec['cie'], 32)
        fde = read(rec['fde'], 84)
        require(cie[:4] == struct.pack('<I', 28) and fde[:4] == struct.pack('<I', 80),
                'target CIE or FDE extent')
        print('LSDA', hex(addr), table.hex(), rows)
        print('CIE', hex(rec['cie']), cie.hex(), 'FDE', hex(rec['fde']), fde.hex())
        return (cie, fde, table), rows

    bodies = []
    for idx, start in enumerate(STARTS):
        rec = ranges[start]
        code = body(start, SIZE)
        off, = elf.address_offsets(start, SIZE)
        require(read(MAP_LOC[idx], 24) == struct.pack('<QQII', 0, 90, 306, 46), 'Location')
        print('writer', hex(start), 'file', hex(off), 'sha256', sha(code), code.hex())
        unwind, rows = eh(rec, LSDA[idx], False)
        refs = chain(idx, body, read)
        extents = {}
        for value, *_ in FIELDS.values():
            va = value[idx] if isinstance(value, tuple) else value
            if va not in GOT and va not in (0x456030, MAP_LOC[idx], UNWIND):
                extents[hex(va)] = ranges[va]['end'] - va
        bodies.append((code, unwind, dict(**rec, file_offset=off, target_body_sha256=sha(code),
                      neighbors=refs, direct_callee_sizes=extents, call_sites=rows)))
    code = body(COLLECT, 1092)
    off, = elf.address_offsets(COLLECT, len(code))
    print('collector', hex(COLLECT), 'file', hex(off), 'sha256', sha(code), code.hex())
    unwind, rows = eh(ranges[COLLECT], 0x30726c, True)
    extents = {hex(va): ranges[va]['end'] - va for va in [0x39077c0, 0x43bd910, ITER_DROP]}
    require(extents == {'0x39077c0': 938, '0x43bd910': 142, '0x3d8d6c0': 90},
            'collector callees')
    collect = (code, unwind, dict(**ranges[COLLECT], file_offset=off, target_body_sha256=sha(code),
                                 direct_callee_sizes=extents, call_sites=rows))
    return bodies, collect, body(ITER_DROP, 90)


ITER_DROP = 0x3d8d6c0
DROP_FIELDS = {47: (0x64df4a0, '_rjem_sdallocx'),
               71: (0x39077c0, '8IntoIter', '10MarginTier', '10dying_next')}
COLLECT = 0x3d70fd0
COLLECT_FIELDS = {
    **{p: (0x39077c0, '8IntoIter', '10MarginTier', '10dying_next')
       for p in (132, 407, 715, 935)},
    309: (0x64df498, '5alloc7raw_vec12handle_error'),
    439: (0x64df480, '_rjem_malloc'),
    855: (0x43bd910, '5alloc7raw_vec', '21do_reserve_and_handle'),
    **{p: (0x64df4a0, '_rjem_sdallocx') for p in (372, 904, 1049)},
    **{p: (0x3d8d6c0, '13drop_in_place', '3Map', '13L1MapIntoIter', '10MarginTier')
       for p in (1019, 1074)},
    **{p: (UNWIND, '_Unwind_Resume') for p in (1057, 1082)},
    **{p: (0x64df4c0, '4core9panicking16panic_in_cleanup') for p in (1063, 1088)},
}
WRITER_HINTS = ('11MarginTable', '9Serialize9serialize', '6encode10Serializer', '5alloc3vec3Vech')
COLLECT_HINTS = ('15MarginTierSerde', '18SpecFromIterNested', '13L1MapIntoIter',
                 '16MarginTableSerde', '11MarginTable', '9from_iter')


def relocations(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    require(table is not None and elf.get_section(table['sh_info']).name == section.name,
            'missing relocation section')
    syms = elf.get_section(table['sh_link'])
    for r in table.iter_relocations():
        yield (r['r_offset'], r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym']))


def object_eh(elf, symbol):
    sec = elf.get_section_by_name('.eh_frame')
    data = sec.data()
    rels = {off: (kind, add, sym) for off, kind, add, sym in relocations(elf, sec)}
    text = elf.get_section(symbol['st_shndx'])
    table = elf.get_section_by_name('.gcc_except_table.' + symbol.name)
    pc, = (offset for offset, (_, _, dst) in rels.items()
           if dst['st_shndx'] == symbol['st_shndx'])
    f = pc - 8
    c = f + 4 - struct.unpack_from('<I', data, f+4)[0]
    for offset, name in [(pc, text.name), (f+17, table.name), (c+19, '.data.DW.ref.rust_eh_personality')]:
        kind, add, dst = rels[offset]
        require((kind, add, dst['st_value']) == (2, 0, 0) and
                elf.get_section(dst['st_shndx']).name == name and
                data[offset:offset+4] == bytes(4), 'EH RELA')
    pers = elf.get_section_by_name('.data.DW.ref.rust_eh_personality')
    (off, kind, add, sym), = relocations(elf, pers)
    require((off, kind, add, sym.name) == (0, 1, 0, 'rust_eh_personality'), 'EH personality')
    length = 4 + struct.unpack_from('<I', data, f)[0]
    return data[c:c+32], data[f:f+length], table.data()


def extract(out):
    objects = []
    for path in sorted((out / 'target/release/deps').glob('*.rcgu.o')):
        if path.name.startswith(("fixtures-", "node115_risk_margin_table_serde-")):
            continue
        raw = path.read_bytes()
        if raw.startswith(b'\x7fELF'):
            objects.append(ELFFile(io.BytesIO(raw)))
    entries = [(e, s) for e in objects for s in e.get_section_by_name('.symtab').iter_symbols()
               if isinstance(s['st_shndx'], int) and s['st_size']]

    def defined(*parts):
        pair, = ((e, s) for e, s in entries if all(p in s.name for p in parts))
        return pair

    def extract_function(*parts):
        elf, sym = defined(*parts)
        sec = elf.get_section(sym['st_shndx'])
        body = sec.data()
        require(sym['st_info']['type'] == 'STT_FUNC' and sec.name == '.text.' + sym.name and
                sym['st_value'] == 0 and len(body) == sym['st_size'], 'compiler extent')
        rows = []
        for pos, kind, add, dst in relocations(elf, sec):
            require(dst['st_value'] == 0, 'interior reference')
            name = dst.name
            if dst['st_info']['type'] == 'STT_SECTION':
                name = elf.get_section(dst['st_shndx']).name
            if kind == 2 and pos == 716:
                require(elf.get_section(dst['st_shndx']).data() == b'collateral_token', 'object key')
            if kind == 2 and pos == 1030:
                owner, loc = defined(dst.name)
                location = owner.get_section(loc['st_shndx'])
                require(location.data() == struct.pack('<QQII', 0, 90, 306, 46), 'object Location')
                (off, typ, addend, path), = relocations(owner, location)
                raw = owner.get_section(path['st_shndx']).data()
                require((off, typ, addend) == (0, 1, 0) and
                        raw[path['st_value']:][:90] == LOCATION, 'object Location path')
            rows.append((pos, kind, add, name))
        eh = object_eh(elf, sym) if '13drop_in_place' not in sym.name else None
        return sym.name, body, rows, eh

    writer = extract_function(*WRITER_HINTS)
    collector = extract_function(*COLLECT_HINTS)
    require(next(r[3] for r in writer[2] if r[0] == 291) == collector[0], 'collector identity')
    drop = extract_function(*COLLECT_FIELDS[1019][1:], '16MarginTableSerde')
    require(next(r[3] for r in collector[2] if r[0] == 1019) == '.text.' + drop[0] and
            next(r[3] for r in collector[2] if r[0] == 132) == drop[2][1][3], 'drop identity')
    return writer, collector, drop


def validate(source, rels, original, start, fields, index=0, displaced=None):
    displaced = displaced or {}
    require(len(source) == len(original), 'extent')
    require([displaced.get(r[0], r[0]) for r in rels] == sorted(fields), 'RELA offsets')
    insns = decode(original)
    bindings, mask, seen = {}, [], {}
    for pos, kind, add, name in rels:
        q = displaced.get(pos, pos)
        value, *parts = fields[q]
        dest = value[index] if isinstance(value, tuple) else value
        expected = 9 if dest in GOT else 2 if dest in (0x456030, MAP_LOC[index]) else 4
        require((kind, add) == (expected, -4) and source[pos:pos+4] == bytes(4), 'RELA shape')
        require(all(part in name for part in parts) and seen.setdefault(dest, name) == name,
                'RELA symbol')
        shift = {2: 3, 4: 1, 9: 2}[kind]
        i = insns[q-shift]
        require(i.size == shift+4 and i.mnemonic == (
            'movups' if dest == 0x456030 else 'lea' if kind == 2 else
            'jmp' if start == ITER_DROP and pos == 47 else 'call') and
            (i.imm_size == 4 if kind == 4 else i.disp_size == 4), 'operand')
        require(pc_ref(i, start) == dest, 'destination')
        bindings[str(pos)] = hex(dest)
        if pos == q:
            mask.append(dict(offset=pos, kind=kind, width=4, addend=add))
    require(len(set(seen.values())) == len(seen), 'aliased symbols')
    result = compare(source, original, mask)
    if not displaced:
        require(result['relocation_qualified'], 'unmasked difference')
    return result, mask, bindings


def controls(source, rels, original, start, fields, index=0):
    for pos, *_ in rels:
        reject('destination', validate, source, rels, flip(original, pos), start, fields, index)
        reject('RELA shape', validate, flip(source, pos), rels, original, start, fields, index)
    reject('unmasked difference', validate, flip(source, 0), rels, original, start, fields, index)
    reject('extent', validate, source[:-1], rels, original, start, fields, index)
    reject('RELA offsets', validate, source, rels[:-1], original, start, fields, index)
    pos, kind, add, name = rels[0]
    for kind2, add2, name2, why in [(kind, 0, name, 'RELA shape'), (2, add, name, 'RELA shape'),
                                    (kind, add, 'other_helper', 'RELA symbol')]:
        reject(why, validate, source, [(pos, kind2, add2, name2), *rels[1:]],
               original, start, fields, index)
    print('Rejected', len(rels), 'target redirects and', len(rels),
          'nonzero compiler fields, unmasked byte, truncation, missing RELA, changed addend, type and symbol')


def check_unwind(built, target_eh, partial=False):
    cie, fde, table = built
    target_cie, target_fde, target_table = target_eh
    # object_eh already checks CIE +19 and FDE +8/+17. The CIE back-pointer,
    # FDE length and optional final four zero bytes are section layout.
    require(len(fde) in (84, 88) and not any(fde[84:]), 'FDE padding')
    require(cie[:19] + cie[23:] == target_cie[:19] + target_cie[23:], 'CIE')
    require(fde[12:17] == target_fde[12:17], 'FDE range')
    diff = [(i, fde[i], target_fde[i]) for i in range(21, 84) if fde[i] != target_fde[i]]
    require(diff == ([(56, 0x57, 0x3f)] if partial else []), 'CFI')
    require(table == target_table, 'LSDA')
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=table.hex(),
                cfi_differences=[list(row) for row in diff])


def confirm_eh(built, target_eh, partial=False):
    cie, fde, table = target_eh
    for why, mutated in [('CIE', (flip(cie, 12), fde, table)),
                         ('CFI', (cie, flip(fde, 56), table)),
                         ('LSDA', (cie, fde, flip(table, 8)))]:
        reject(why, check_unwind, built, mutated, partial)
    result = check_unwind(built, target_eh, partial)
    print('Object unwind', result, 'rejected CIE, CFI and LSDA changes')
    return result


def build(test):
    with tempfile.TemporaryDirectory(prefix='risk-rmp-') as td:
        out = Path(td)
        env = dict(os.environ, CARGO_HOME=td+'/home', CARGO_TARGET_DIR=td+'/target',
                   CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0',
                   RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        shutil.copytree(CRATE / 'src', out / 'src')
        shutil.copyfile(CRATE / 'Cargo.lock', out / 'Cargo.lock')
        # A private copy permits integration tests without editing the shared crate.
        manifest = (CRATE / 'Cargo.toml').read_text()
        (out / 'Cargo.toml').write_text(manifest.replace('path = "../', f'path = "{CRATE.parent}/'))
        (out / 'tests').mkdir()
        shutil.copyfile(HERE / 'fixtures.rs', out / 'tests/fixtures.rs')

        def cargo(verb, *args):
            cmd = ['cargo', '+1.95.0', verb, '--offline', '--release', '--locked', '-j', '1', *args]
            print('RUSTFLAGS =', env['RUSTFLAGS'], *cmd, flush=True)
            result = subprocess.run(cmd, env=env, cwd=out, text=True, capture_output=True)
            require(result.returncode == 0, result.stdout + result.stderr)
            if result.stdout:
                print(result.stdout.strip())

        cargo('build', '--bin', 'risk_margin_table_serde')
        result = extract(out)
        if test:
            cargo('test', '--lib', '--test', 'fixtures')
        return result


def report(src, result, mask, bindings, rec):
    name, code, rels, _ = src
    print('Compiler', name, sha(code), code.hex())
    print('Measured', hex(rec['start']), result)
    for pos, kind, add, sym in rels:
        print('RELA', pos, kind, add, sym, '->', bindings[str(pos)])
    return dict(**rec, source_body_sha256=sha(code), symbol=name, relocations=mask,
                source_references=rels, bindings=bindings, comparison=result)


def collector(src, original, drop_src, drop_body):
    code, unwind, rec = original
    eh = confirm_eh(src[3], unwind)
    result, mask, refs = validate(src[1], src[2], code, COLLECT, COLLECT_FIELDS)
    controls(src[1], src[2], code, COLLECT, COLLECT_FIELDS)
    rec = report(src, result, mask, refs, rec)
    rec['unwind'] = eh
    # The iterator drop has separate foundation coverage. It is corroboration only.
    result, mask, refs = validate(drop_src[1], drop_src[2], drop_body, ITER_DROP, DROP_FIELDS)
    controls(drop_src[1], drop_src[2], drop_body, ITER_DROP, DROP_FIELDS)
    rec['iterator_drop'] = report(drop_src, result, mask, refs, dict(
        start=ITER_DROP, end=ITER_DROP + len(drop_body), target_body_sha256=sha(drop_body)))
    return rec


def error_paths(body):
    # Offsets in each #115 FDE, including the short jump from the collector
    # landing pad to the shared description cleanup.
    insns = decode(body)
    for pc, (op, dest) in {
        524: ('jne', 767), 651: ('jne', 859), 755: ('jne', 883),
        763: ('jne', 793), 765: ('jmp', 807), 791: ('je', 807), 815: ('je', 838),
        879: ('jne', 793), 881: ('jmp', 807), 912: ('jne', 793), 914: ('jmp', 807),
        1210: ('jmp', 1233), 1239: ('je', 1255),
    }.items():
        require((insns[pc].mnemonic, insns[pc].operands[0].imm) == (op, dest) and
                dest in insns, 'error or cleanup branch')
    require(insns[520].operands[1].imm == insns[751].operands[1].imm == 2 and
            insns[643].disp == 4 and all(insns[pc].operands[1].imm == -(1 << 63)
                                         for pc in (633, 767, 888)), 'result tags')
    require(insns[858].mnemonic == 'ret' and insns[859].disp == insns[864].disp == 16 and
            insns[868].mnemonic == insns[872].mnemonic == 'movups', 'tier propagation')


def writers(src, bodies):
    name, code, rels, eh = src
    displaced = {827: 803, 858: 834}
    require(code == (OLD / 'writer.bin').read_bytes(), 'baseline changed')
    # Reuse the existing straight-line and branch proof on the lowest writer.
    # Establish the other two separately through their own concrete destinations.
    cfg = runpy.run_path(str(ROOT / 'research/work-items/RE-007-i3916-risk-table-writer-cfg/verify.py'))
    cfg['compare'](code, rels, bodies[0][0])
    out = {}
    for idx, (original, target_eh, rec) in enumerate(bodies):
        start = STARTS[idx]
        error_paths(original)
        for pos in [525, 653, 756, 764, 766, 792, 816, 880, 882, 913, 915, 1211, 1240]:
            reject('error or cleanup branch', error_paths, flip(original, pos))
        reject('result tags', error_paths, flip(original, 635))
        reject('tier propagation', error_paths, flip(original, 863))
        unwind = confirm_eh(eh, target_eh, True)
        result, mask, refs = validate(code, rels, original, start, FIELDS, idx, displaced)
        require(len(mask) == 24 and len(result['non_relocation_difference_offsets']) == 93,
                'baseline differences')
        # This comparison is target-to-target only. Neither displaced compiler
        # reference enters the registered mask or earns a matched byte.
        twin_mask = mask + [dict(offset=x, kind=9, width=4, addend=-4)
                            for x in displaced.values()]
        for pos in FIELDS:
            reject('destination', validate, code, rels, flip(original, pos), start,
                   FIELDS, idx, displaced)
        twin = compare(bodies[0][0], original, twin_mask)
        require(twin['relocation_qualified'], 'writer identity')
        print('Target copies vs first', hex(start), twin)
        print('Rejected 26 redirects, 13 branches, tag and tier error load')
        rec = report(src, result, mask, refs, rec)
        rec['unwind'] = unwind
        rec['versus_lower_target'] = twin
        rec['displaced_compiler_offsets'] = {str(k): v for k, v in displaced.items()}
        out[hex(start)] = rec
    return out


def measure(built):
    bodies, collect, drop = target()
    return dict(target_sha256=SHA, collector=collector(built[1], collect, built[2], drop),
                writers=writers(built[0], bodies))


@cache
def portable_name(name, pos=None):
    # Keep the entire Rust type path, generic arguments and closure ordinal.
    # The crate disambiguators, LLVM promotion suffixes and anonymous data
    # hashes depend on the absolute paths of vendored dependencies.
    if pos in (716, 1030):
        anon = re.fullmatch(r'anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+', name)
        require(anon is not None, 'anonymous data label')
        # extract_function has checked the literal, Location and its path.
        return f'anon.{pos}.{anon[1]}'
    section = '.text.' if name.startswith('.text.') else ''
    encoded = name.removeprefix(section)
    if not encoded.startswith('_R'):
        return name
    encoded = re.sub(r'\.llvm\.\d+$', '', encoded)
    require(re.fullmatch(r'_R[A-Za-z0-9_]+', encoded) is not None, 'bad Rust symbol')
    path = subprocess.check_output(['c++filt', '-s', 'rust', '-i', encoded], text=True).strip()
    require(bool(path) and path != encoded and '::' in path, 'Rust demangling failed')
    return section + path


def portable(raw):
    """For cross-checkout replay only. Both source builds must still be identical."""
    data = json.loads(raw)
    for row in [data['collector'], data['collector']['iterator_drop'], *data['writers'].values()]:
        row['symbol'] = portable_name(row['symbol'])
        for ref in row['source_references']:
            ref[3] = portable_name(ref[3], ref[0])
        if 'unwind' in row:
            fde = bytes.fromhex(row['unwind']['fde'])
            # object_eh followed this pointer and checked the exact CIE,
            # personality relocation, code and LSDA in each object.
            require(4 + struct.unpack_from('<I', fde)[0] == len(fde) and
                    struct.unpack_from('<I', fde, 4)[0] >= 36, 'CIE back-pointer')
            row['unwind']['fde'] = (fde[:4] + fde[8:]).hex()
    return data


def check_records(raw, recorded):
    current = portable(raw)
    require(current == portable(recorded), 'cross-checkout evidence differs')
    # A same-length type change survives name demangling and must be detected.
    name = current['collector']['symbol']
    changed = raw.replace(b'15MarginTierSerde', b'15MarginTiarSerde', 1)
    require(changed != raw and portable(changed)['collector']['symbol'] != name,
            'demangled type mutation')
    print('Full Rust paths agree, rejected changed tier type. Raw records identical:', raw == recorded)


def main():
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'host')
    print('RE-007 #3916, static node 115', SHA)
    print('Linux x86-64', 'python', platform.python_version(),
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    for cmd in [['rustc', '+1.95.0', '-vV'], ['cargo', '+1.95.0', '-V']]:
        print(subprocess.check_output(cmd, text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'src/main.rs', 'src/lib.rs'):
        print('input', path, sha((CRATE / path).read_bytes()))
    built = build(test=True)
    require(built == build(test=False), 'clean builds disagree')
    print('Two clean release builds agree on symbols, raw bodies, references and unwind')
    records = measure(built)
    files = {'records.json': (json.dumps(records, indent=2, sort_keys=True) + '\n').encode(),
             'collector.bin': built[1][1]}
    for filename, raw in files.items():
        path = HERE / filename
        if sys.argv[1:] == ['--record']:
            path.write_bytes(raw)
        recorded = path.read_bytes()
        if filename == 'records.json':
            check_records(raw, recorded)
        else:
            require(raw == recorded, 'evidence differs: ' + filename)
        print('checked', filename, len(recorded), sha(recorded))
    print('Collector matched excluding 16 fields. Three table writers remain partial.')


if __name__ == '__main__':
    main()
