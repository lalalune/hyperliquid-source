#!/usr/bin/env python3
"""RE-007 #3916. Check the two lower MarginTierSerde writers, including their RELAs."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

PRIOR = HERE.parent / 'RE-007-i3916-risk-margin-table-serde-wave2'
CRATE = ROOT / 'src/node115-risk-margin-table-serde'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VEC, FALLIBLE = 0x274F300, 0x274F5C0
UINT, RESERVE = 0x25E9F10, 0x231E050
MAP, ARRAY, STR, NUMBER = 0x25E7670, 0x25E7940, 0x25E8750, 0x25E9C70
LOW, LEV, DED = 0x5F6D99, 0x5F6DA4, 0x5F6DB0
KEYS = {LOW: b'lower_bound', LEV: b'max_leverage', DED: b'maintenance_deduction'}
# Offset of the compiler relocation field, not the opcode.
SITES = {
    VEC: [(158, UINT), (269, UINT), (337, DED), (379, UINT)] +
         [(i, RESERVE) for i in (454, 487, 527, 564, 600, 637, 673)],
    FALLIBLE: [(50, MAP), (100, ARRAY), (125, LOW), (138, STR), (164, NUMBER),
               (193, LEV), (206, STR), (230, NUMBER), (255, DED), (268, STR), (291, NUMBER)],
}
EXTENTS = {VEC: 690, FALLIBLE: 346, UINT: 901, RESERVE: 142, MAP: 713,
           ARRAY: 713, STR: 1184, NUMBER: 658, 0x2246F20: 844, 0x224A250: 844}
CALLERS = {
    0x2246F20: [(0x2246FE8, FALLIBLE), (0x2247019, FALLIBLE),
                (0x224711D, FALLIBLE), (0x224714B, VEC)],
    0x224A250: [(i, VEC) for i in (0x224A318, 0x224A349, 0x224A44D, 0x224A47B)],
}
WRITER = {VEC: '5alloc3vec3Vech', FALLIBLE: '14FallibleWriter'}
ROLES = {
    UINT: ('3rmp6encode4uint10write_uint', WRITER[VEC]),
    RESERVE: ('5alloc7raw_vec', '7reserve21do_reserve_and_handle', '6Global'),
    MAP: ('3rmp6encode13write_map_len', WRITER[FALLIBLE]),
    ARRAY: ('3rmp6encode15write_array_len', WRITER[FALLIBLE]),
    STR: ('3rmp6encode3str9write_str', WRITER[FALLIBLE]),
    NUMBER: ('3rmp6encode4uint10write_uint', WRITER[FALLIBLE]),
}
CMD = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
       '--bin', 'risk_margin_table_serde', '--', '-Clinker=true']
FLAGS = '-Csymbol-mangling-version=v0 -Csave-temps'


def require(test, msg):
    if not test:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(elf, sym):
    section = elf.get_section(sym['st_shndx'])
    body = section.data()
    require(sym['st_value'] == 0 and sym['st_size'] == len(body)
            and section.name == '.text.' + sym.name, 'split symbol')
    table, = (s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'
              and s['sh_info'] == sym['st_shndx'])
    rels = []
    for r in table.iter_relocations():
        dst = elf.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
        require(dst['st_value'] == 0, 'interior symbol')
        literal = None
        if r['r_info_type'] == 2:
            data = elf.get_section(dst['st_shndx'])
            require(data.name.startswith('.rodata.') and dst['st_size'] == data.data_size,
                    'not a complete literal')
            literal = data.data()
        rels.append((r['r_offset'], r['r_info_type'], r['r_addend'], dst.name, literal))
    return sym.name, body, rels


def build():
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target',
                   RUSTFLAGS=FLAGS, CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        run = subprocess.run(CMD, cwd=CRATE, env=env, text=True, capture_output=True)
        require(run.returncode == 0, run.stderr)
        for obj in Path(tmp, 'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            with obj.open('rb') as stream:
                if stream.read(4) != b'\x7fELF':
                    continue
                stream.seek(0)
                elf = ELFFile(stream)
                for sym in elf.get_section_by_name('.symtab').iter_symbols():
                    if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                        continue
                    if not all(x in sym.name for x in ('31node115_risk_margin_table_serde',
                               '15MarginTierSerde', '9Serialize9serialize', '6encode10Serializer')):
                        continue
                    va, = (va for va, hint in WRITER.items() if hint in sym.name)
                    require(va not in out, 'duplicate writer')
                    out[va] = extract(elf, sym)
    require(out.keys() == SITES.keys(), 'missing writer')
    return out


def decode(code, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(code, va))
    require(sum(i.size for i in instructions) == len(code), 'partial decode')
    return instructions


def incoming(va, code):
    sites = [(i.address, i.operands[0].imm) for i in decode(code, va)
             if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm in SITES]
    require(sites == CALLERS[va], 'wrong writer called')
    return sites


def compare(va, body, rels, target, keys):
    require(len(body) == len(target) == EXTENTS[va], 'extent')
    require(len(rels) == len(SITES[va]), 'RELA count')
    ends = {i.address + i.size - va: i for i in decode(target, va)}
    fields = set()
    symbols = {}
    for (offset, kind, addend, name, literal), (pos, dest) in zip(rels, SITES[va]):
        require((offset, kind, addend) == (pos, 2 if dest in KEYS else 4, -4), 'RELA shape')
        require(body[pos:pos+4] == bytes(4), 'placed operand')
        ins = ends.get(pos + 4)
        require(ins is not None, 'wrong instruction boundary')
        if dest in KEYS:
            require(literal == keys[dest] == KEYS[dest], 'wrong key')
            require(ins.mnemonic == ('movups' if va == VEC else 'lea')
                    and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP
                    and ins.disp_size == 4, 'key load')
        else:
            require(all(part in name for part in ROLES[dest]), 'wrong helper symbol')
            require(ins.mnemonic == 'call' and ins.bytes[0] == 0xe8 and ins.size == 5,
                    'direct call')
        require(symbols.setdefault(dest, name) == name, 'inconsistent symbol')
        actual = va + pos + 4 + struct.unpack_from('<i', target, pos)[0]
        require(actual == dest, 'wrong destination')
        fields.update(range(pos, pos+4))
    require(len(set(symbols.values())) == len(symbols), 'aliased destinations')
    require(all(x == y for i, (x, y) in enumerate(zip(body, target)) if i not in fields),
            'non-relocation difference')
    return len(body) - len(fields)


def reject(reason, func, *args):
    try:
        func(*args)
    except ValueError as exc:
        require(str(exc) == reason, f'unexpected failure {exc}')
        return
    raise ValueError(f'accepted {reason}')


def flip(buf, at):
    return buf[:at] + bytes([buf[at] ^ 1]) + buf[at+1:]


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == SHA, 'node digest')
    print(HERE.name, SHA, capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    secs = {s['name']: s for s in sections(data)}
    ranges = {(r['start'], r['end']) for r in eh_frame_records(data)[1]}

    def read(section, va, size):
        s = secs[section]
        delta = va - s['address']
        require(0 <= delta <= s['size'] - size, 'outside section')
        pos = s['offset'] + delta
        return data[pos:pos+size]

    keys = {k: read('.rodata', k, len(v)) for k, v in KEYS.items()}
    text = {}
    for va, size in EXTENTS.items():
        require((va, va+size) in ranges, 'FDE extent')
        text[va] = read('.text', va, size)
        print(f'FDE {va:#x}..{va+size:#x}', sha(text[va]))
    # These two 713-byte helpers have the same control flow. Their markers differ.
    for va, markers in ((MAP, (0x80, 0xde, 0xdf)), (ARRAY, (0x90, 0xdc, 0xdd))):
        ins = {i.address - va: (i.mnemonic, i.operands[1].imm)
               for i in decode(text[va], va) if i.mnemonic in ('mov', 'cmp')
               and i.operands[1].type == capstone.CS_OP_IMM}
        require((ins[0x1f], ins[0x7f], ins[0x71]) ==
                (('mov', markers[0]), ('cmp', markers[1]), ('cmp', markers[2])), 'markers')
        print(hex(va), 'MessagePack markers', bytes(markers).hex())
    for va in CALLERS:
        for site, dest in incoming(va, text[va]):
            print(f'{site:#x} {read(".text", site, 5).hex()} -> {dest:#x}')
            reject('wrong writer called', incoming, va, flip(text[va], site-va+1))
    print('Rejected eight caller mutations')
    print('cd', CRATE.relative_to(ROOT), 'RUSTFLAGS =', FLAGS, 'command =', *CMD)
    first = build()
    require(first == build(), 'rebuild mismatch')
    print('Two clean builds agree on symbols, code, relocation records and literals')
    prior = json.loads((PRIOR / 'records.json').read_text())
    archive = (PRIOR / 'bodies.bin').read_bytes()
    for va, (name, body, rels) in sorted(first.items()):
        original = text[va]
        equal = compare(va, body, rels, original, keys)
        record, = (r for r in prior['records'] if r['start'] == va)
        offset = record['source_offset']
        require(body == archive[offset:offset+record['size']], 'old compiler bytes')
        require(record['relocations'] == [dict(offset=i, kind=k, addend=a, width=4)
                                          for i, k, a, _, _ in rels], 'old masks')
        print(hex(va), name, sha(body))
        print('source', body.hex())
        print('target', original.hex())
        print('raw equal', sum(x == y for x, y in zip(body, original)), '/', len(body),
              'outside fields', equal, '/', equal)
        for (_, _, _, symbol, literal), (pos, dest) in zip(rels, SITES[va]):
            print(f'+{pos} {original[pos:pos+4].hex()} -> {dest:#x}', symbol, literal)
            reject('wrong destination', compare, va, body, rels, flip(original, pos), keys)
            reject('placed operand', compare, va, flip(body, pos), rels, original, keys)
            if dest in keys:
                bad = dict(keys)
                bad[dest] = flip(keys[dest], len(keys[dest])-1)
                reject('wrong key', compare, va, body, rels, original, bad)
        if va == FALLIBLE:
            swapped = bytearray(original)
            struct.pack_into('<i', swapped, 50, ARRAY - (va + 54))
            struct.pack_into('<i', swapped, 100, MAP - (va + 104))
            reject('wrong destination', compare, va, body, rels, bytes(swapped), keys)
            print('Rejected swapped map/array calls to valid equal-length FDEs')
        bad = rels.copy()
        bad[0] = (*rels[0][:3], rels[-1][3], None)
        reject('wrong helper symbol', compare, va, body, bad, original, keys)
        reject('RELA count', compare, va, body, rels[:-1], original, keys)
        reject('non-relocation difference', compare, va, flip(body, 0), rels, original, keys)
        reject('extent', compare, va, body[:-1], rels, original, keys)
        print('Rejected every redirected and placed field, changed literal tails,',
              'wrong symbol, missing relocation, opcode change and truncation')


if __name__ == '__main__':
    main()
