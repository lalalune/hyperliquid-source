#!/usr/bin/env python3
"""RE-007 #3916. Unmatched MarginTable writer, node 115. Static inspection only."""
import io
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
tier = runpy.run_path(str(HERE.parent / 'RE-007-i3916-risk-tier-bindings/verify.py'))
require, decode, sha = (tier[k] for k in ('require', 'decode', 'sha'))
CMD, FLAGS = tier['CMD'], tier['FLAGS']
START, SIZE = 0x274E900, 1263
CALLER, SITE = 0x2290D80, 0x2290E51
PATH = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs'
LOCATION, TOKEN, UNWIND = 0x64304C0, 0x456030, 0x63F0A50
GOT = {0x64DF480: 0x6355830, 0x64DF508: 'memcpy', 0x64DF4A0: 0x635DE30,
       0x64DF830: 0x1680C10, 0x64DF498: 0x141E264}
# Object offset, observed target destination and compiler symbol fragments.
FIELDS = {
    44: (0x64DF480, '_rjem_malloc'), 71: (0x64DF508, 'memcpy'),
    111: (0x2466D20, '8BTreeMap', '13clone_subtree', '10MarginTier'),
    153: (0x24EBD00, '8VecDeque', '10MarginTier', '5Clone5clone'),
    291: (0x3D70FD0, '15MarginTierSerde', '13L1MapIntoIter', '9from_iter'),
    516: (0x25E8BF0, '3rmp6encode3str9write_str', '5alloc3vec3Vech'),
    629: (0x224A250, '9rmp_serde6encode', '11collect_seq', '15MarginTierSerde'),
    716: (TOKEN,), 743: (0x25E9F10, '3rmp6encode4uint10write_uint', '5alloc3vec3Vech'),
    1030: (LOCATION,), 1036: (0x64DF830, '4core6option13unwrap_failed'),
    1206: (0x64DF498, '5alloc7raw_vec12handle_error'),
    1221: (0x2782670, '13drop_in_place', '16MarginTableSerde'),
    **{o: (0x231E050, '5alloc7raw_vec', '21do_reserve_and_handle') for o in
       (386, 936, 970, 1008, 1062, 1100, 1139, 1177)},
    **{o: (0x64DF4A0, '_rjem_sdallocx') for o in (827, 858, 1251)},
    **{o: (UNWIND, '_Unwind_Resume') for o in (1229, 1259)},
}


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target',
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=FLAGS)
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        run = subprocess.run(CMD, cwd=tier['CRATE'], env=env, text=True, capture_output=True)
        require(run.returncode == 0, run.stderr)
        objects = []
        for obj in Path(tmp, 'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = obj.read_bytes()
            if data.startswith(b'\x7fELF'):
                objects.append(ELFFile(io.BytesIO(data)))

    def defined(*hints):
        pair, = ((e, s) for e in objects for s in e.get_section_by_name('.symtab').iter_symbols()
                 if isinstance(s['st_shndx'], int) and s['st_size']
                 and all(h in s.name for h in hints))
        return pair

    def relocations(elf, sym):
        tables = [s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'
                  and s['sh_info'] == sym['st_shndx']]
        table, = tables
        for r in table.iter_relocations():
            dst = elf.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
            yield r['r_offset'], r['r_info_type'], r['r_addend'], dst

    elf, sym = defined('11MarginTable', '9Serialize9serialize', '6encode10Serializer', '5alloc3vec3Vech')
    code = elf.get_section(sym['st_shndx']).data()
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
            and sym['st_size'] == len(code) == SIZE, 'writer symbol')
    rels = []
    for pos, kind, add, dst in relocations(elf, sym):
        require(dst['st_value'] == 0, 'interior destination')
        if pos == 716:
            key = elf.get_section(dst['st_shndx'])
            require(key.name.startswith('.rodata.') and key.data() == b'collateral_token', 'source key')
        if pos == 1030:
            owner, loc = defined(dst.name)
            require(owner.get_section(loc['st_shndx']).data() == struct.pack('<QQII', 0, 90, 306, 46),
                    'source location')
            (off, k, a, path), = relocations(owner, loc)
            require((off, k, a) == (0, 1, 0), 'location pointer')
            begin = path['st_value']
            require(owner.get_section(path['st_shndx']).data()[begin:begin+90] == PATH, 'source path')
        rels.append((pos, kind, add, dst.name))
    return sym.name, code, rels


def target():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == tier['SHA'], 'target digest')
    elf = ELFFile(io.BytesIO(data))
    fdes = {(r['start'], r['end']) for r in tier['eh_frame_records'](data)[1]}
    starts = {s for s, _ in fdes}

    def read(sec, va, length):
        s = elf.get_section_by_name(sec)
        delta = va - s['sh_addr']
        require(0 <= delta <= s['sh_size']-length, 'section range')
        p = s['sh_offset'] + delta
        return data[p:p+length]

    require((START, START+SIZE) in fdes and (CALLER, CALLER+320) in fdes, 'writer or caller range')
    caller = read('.text', CALLER, 320)
    calls = [(i.address, i.operands[0].imm) for i in decode(caller, CALLER) if i.mnemonic == 'call']
    require(calls == [(0x2290DD3, 0x25E7C10), (0x2290E37, 0x25E9F10), (SITE, START),
                      (0x2290E68, 0x22999E0), (0x2290EB2, 0x231E050)], 'pair writer calls')
    print('caller', hex(CALLER), sha(caller), hex(SITE), read('.text', SITE, 5).hex(), hex(START))
    for section in ('.rela.dyn', '.rela.plt'):
        table = elf.get_section_by_name(section)
        symbols = elf.get_section(table['sh_link'])
        relas = {r['r_offset']: r for r in table.iter_relocations()}
        if section == '.rela.plt':
            require(read('.plt', UNWIND, 6).hex() == 'ff2522d70f00', 'unwind stub')
            slot = UNWIND + 6 + 0xfd722
            read('.got.plt', slot, 8)
            row = relas[slot]
            require(row['r_info_type'] == 7 and symbols.get_symbol(row['r_info_sym']).name ==
                    '_Unwind_Resume' and row['r_addend'] == 0, 'unwind import')
            print('PLT', hex(UNWIND), 'GOT', hex(slot), '_Unwind_Resume')
            continue
        for addr, value in {**GOT, LOCATION: 0x4449E9}.items():
            read('.data.rel.ro' if addr == LOCATION else '.got', addr, 8)
            r = relas[addr]
            if isinstance(value, int):
                require((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, value)
                        and (addr == LOCATION or value in starts), 'relative target')
            else:
                require(r['r_info_type'] == 6 and r['r_addend'] == 0
                        and symbols.get_symbol(r['r_info_sym']).name == value, 'import')
            print(hex(addr), '->', hex(value) if isinstance(value, int) else value)
    require(read('.data.rel.ro', LOCATION+8, 16) == struct.pack('<QII', 90, 306, 46)
            and read('.rodata', 0x4449E9, 90) == PATH, 'target location')
    require(read('.rodata', TOKEN, 16) == b'collateral_token', 'target key')
    require(all(v[0] in starts or v[0] in GOT or v[0] in (LOCATION, TOKEN, UNWIND)
                for v in FIELDS.values()), 'not an FDE')
    return read('.text', START, SIZE)


def compare(code, rels, original, verbose=False):
    require(len(code) == len(original) == SIZE, 'body length')
    require([r[0] for r in rels] == sorted(FIELDS), 'relocation offsets')
    src = {i.address: i for i in decode(code, 0)}
    dst = {i.address: i for i in decode(original, 0)}
    # Compare each straight-line span once. Branches with different displacements
    # or fallthroughs are checked separately below. No reordered image is built.
    spans = [(0, 0, 651), (657, 657, 106), (767, 767, 24),
             (795, 859, 20), (817, 793, 66), (883, 883, 29), (916, 916, 347)]
    link = {a+i: b+i for a, b, n in spans for i in range(n)}
    branches = {
        # source offset, target offset, mnemonic, branch destination in that body
        'tier failure': (651, 651, [('jne', 795)], [('jne', 859)]),
        'success': (763, 763, [('jne', 817), ('jmp', 831)], [('jne', 793), ('jmp', 807)]),
        'description failure': (791, 791, [('jne', 817), ('jmp', 831)], [('je', 807)]),
        'tier cleanup': (815, 879, [('je', 831)], [('jne', 793), ('jmp', 807)]),
        'token failure': (912, 912, [('jne', 817), ('jmp', 831)], [('jne', 793), ('jmp', 807)]),
    }
    for insns, covered, column in [(src, set(link), 0), (dst, set(link.values()), 1)]:
        for row in branches.values():
            pc = row[column]
            for mnemonic, dest in row[2+column]:
                require(pc in insns and dest in insns, 'branch boundary')
                i = insns[pc]
                require((i.mnemonic, i.operands[0].imm) == (mnemonic, dest), 'cleanup branch')
                covered.update(range(pc, pc+i.size))
                pc += i.size
            if len(row[2+column]) == 1:
                require(pc == (657 if row[0] == 651 else (817, 793)[column]), 'fallthrough')
        require(covered == set(range(SIZE)), 'incomplete comparison')
    masked = set()
    symbols = {}
    for pos, kind, add, symbol in rels:
        address, *parts = FIELDS[pos]
        k = 9 if address in GOT else 2 if address in (TOKEN, LOCATION) else 4
        require((kind, add) == (k, -4) and code[pos:pos+4] == bytes(4), 'RELA shape')
        require(all(p in symbol for p in parts), 'symbol role')
        require(symbols.setdefault(address, symbol) == symbol, 'inconsistent destination')
        shift = {4: 1, 9: 2, 2: 3}[k]
        q = link[pos]
        require(pos-shift in src and q-shift in dst, 'operand alignment')
        ins = dst[q-shift]
        require(ins.size == shift+4 and ins.mnemonic == {4: 'call', 9: 'call', 2:
                'movups' if address == TOKEN else 'lea'}[k], 'instruction')
        actual = START + q + 4 + struct.unpack_from('<i', original, q)[0]
        require(actual == address, 'destination')
        masked.update(range(pos, pos+4))
        if verbose:
            print(f'object +{pos} kind {kind} target +{q} {ins.bytes.hex()} -> {address:#x}', symbol)
    require(len(set(symbols.values())) == len(symbols), 'symbol alias')
    require(all(code[a] == original[b] for a, b in link.items() if a not in masked), 'span mismatch')
    if verbose:
        print('span bytes', len(link), 'RELA bytes', len(masked), 'branch bytes', SIZE-len(link))
        for label, row in branches.items():
            print(label, row)


def main():
    print(HERE.name, tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    original = target()
    print('cd', tier['CRATE'].relative_to(ROOT), 'RUSTFLAGS =', FLAGS, 'command =', *CMD)
    result = build()
    require(result == build(), 'rebuild')
    name, code, rels = result
    print('Two clean builds agree', name)
    print('source', sha(code), code.hex())
    print('target', sha(original), original.hex())
    diffs = [i for i, (x, y) in enumerate(zip(code, original)) if x != y]
    print('Raw differences', len(diffs), diffs)
    print('Source RELA offsets in mismatch region', [i for i in FIELDS if 791 <= i < 883])
    require(653 in diffs and 791 in diffs, 'expected layout difference')
    compare(code, rels, original, True)
    for pos in FIELDS:
        q = pos-24 if pos in (827, 858) else pos
        tier['reject']('destination', compare, code, rels, tier['flip'](original, q))
    for pos in [653, 764, 766, 792, 880, 882, 913, 915]:
        tier['reject']('cleanup branch', compare, code, rels, tier['flip'](original, pos))
    tier['reject']('span mismatch', compare, code, rels, tier['flip'](original, 863))
    tier['reject']('body length', compare, code[:-1], rels, original)
    tier['reject']('relocation offsets', compare, code, rels[:-1], original)
    print('Rejected 26 destination changes, 8 branch changes, changed error load, truncation and missing RELA')
    print('UNMATCHED: different order and branches, no window credit')


if __name__ == '__main__':
    main()
