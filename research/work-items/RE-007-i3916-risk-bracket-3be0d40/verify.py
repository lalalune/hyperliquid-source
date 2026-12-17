#!/usr/bin/env python3
"""RE-007 #3916. Check a risk bracket against its actual decoder context."""
import csv
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/fde_extents.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = ROOT / 'research/work-items'
READER = 0x3BE0D40
CALLER = 0x31FE860
EXTENTS = {READER: 0x3BE0DBE, CALLER: 0x32010CD, 0x333C8C0: 0x333D08D,
           0x3EEAC30: 0x3EEAC99, 0x3F14770: 0x3F14789}
SITES = {0x320065B: READER, 0x3BE0D50: 0x333C8C0, 0x31FEF5F: 0x333C8C0,
         0x333C9EC: 0x3EEAC30}
LEAS = {0x320092D: 0x6464360, 0x3EEAC47: 0x647AFA0, 0x3F1477B: 0x945129}
TYPE = b'struct MultiSigVecData with 5 elements'


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def inspect(bodies, bindings, label, expected):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    instructions = {}
    for start, end in EXTENTS.items():
        decoded = list(cs.disasm(bodies[start], start))
        check(sum(i.size for i in decoded) == end-start, 'incomplete decode')
        instructions.update((i.address, i) for i in decoded)
        if start == READER:
            check([i.address for i in decoded if i.mnemonic == 'call'] == [READER+16],
                  'reader call inventory')
    for addr, dest in SITES.items():
        i = instructions[addr]
        check(i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
              and i.operands[0].imm == dest, 'call '+hex(addr))
    for addr, dest in LEAS.items():
        i = instructions[addr]
        check(i.mnemonic == 'lea' and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
              and i.address+i.size+i.disp == dest, 'LEA '+hex(addr))
    for addr, op in [(0x3BE0D4B, 'mov edx, 1'), (0x3BE0D59, 'cmp al, 9'),
                     (0x3200665, 'cmp sil, 9'), (0x3F14782, 'mov edx, 0xa')]:
        i = instructions[addr]
        check(i.mnemonic+' '+i.op_str == op, 'instruction '+hex(addr))
    check(sorted(bindings) == [(0x6464360, 8, 0x7948B7), (0x647AFB8, 8, 0x3F14770)],
          'RELATIVE bindings')
    check(label == TYPE and expected == b'byte array', 'decoder labels')
    return instructions


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, 'node digest')
    print(SHA, 'capstone', capstone.__version__)
    with (ITEMS/'RE-007-node115-risk-mapped-inventory/inventory.tsv').open() as f:
        rows = list(csv.DictReader(f, delimiter='\t'))
    for addr in [0x38B6670, READER]:
        row, = [r for r in rows if int(r['start_va'], 16) == addr]
        check(row['sources'] == 'risk_bracketed' and row['byte_window_status'] == 'uncompared',
              'historical bracket')
    fdes = {(f['start'], f['end']) for f in eh_frame_records(data)[1]}
    check(set(EXTENTS.items()) <= fdes, 'FDE bounds')
    elf = ELFFile(io.BytesIO(data))

    def read(name, addr, size):
        section = elf.get_section_by_name(name)
        off = addr-section['sh_addr']
        check(0 <= off <= section['sh_size']-size, name)
        start = section['sh_offset']+off
        return data[start:start+size]

    section = elf.get_section_by_name('.text')
    text = section.data()
    for opcode, wanted in [(bytes([0xe8]), [0x320065B]), (bytes([0xe9]), [])]:
        candidates = []
        pos = text.find(opcode)
        while 0 <= pos <= len(text)-5:
            va = section['sh_addr']+pos
            if va+5+struct.unpack_from('<i', text, pos+1)[0] == READER:
                candidates.append(va)
            pos = text.find(opcode, pos+1)
        check(candidates == wanted, 'incoming rel32 census')
        print(opcode.hex(), [hex(addr) for addr in candidates])
    bindings = []
    for addr, kind, addend in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
        if addr in (0x6464360, 0x647AFB8):
            bindings.append((addr, kind, addend))
        check((kind, addend) != (8, READER), 'new incoming RELATIVE pointer')
    check(read('.data.rel.ro', 0x6464368, 8) == struct.pack('<Q', len(TYPE)), 'name length')
    check(read('.data.rel.ro', 0x647AFA0, 24) == struct.pack('<QQQ', 0, 0, 1), 'vtable header')
    label = read('.rodata', 0x7948B7, len(TYPE))
    expected = read('.rodata', 0x945129, 10)
    bodies = {a: read('.text', a, b-a) for a,b in EXTENTS.items()}
    inst = inspect(bodies, bindings, label, expected)
    for site in sorted([*SITES, *LEAS, 0x3200665, 0x3BE0D4B, 0x3BE0D59, 0x3F14782]):
        i = inst[site]
        print(hex(site), i.bytes.hex(), i.mnemonic, i.op_str)
    print(bindings, label, expected)
    print('candidate', hex(READER), bodies[READER].hex())
    for site in [*SITES, *LEAS, 0x3BE0D59, 0x3200665]:
        base, = [a for a,b in EXTENTS.items() if a <= site < b]
        copy = bytearray(bodies[base])
        copy[site-base+inst[site].size-1] ^= 1
        reject({**bodies, base: bytes(copy)}, bindings, label, expected)
    reject(bodies, bindings[:-1], label, expected)
    reject(bodies, bindings, b'struct MarginTableSerde with 3 elements', expected)
    reject(bodies, bindings, label, b'byte value')
    print('12 controls rejected. Known risk bracket for comparison follows.', flush=True)
    subprocess.run([sys.executable, ITEMS/'RE-007-i3916-risk-margin-reader/verify.py'],
                   cwd=ROOT, check=True)


def reject(*args):
    try:
        inspect(*args)
    except ValueError as exc:
        print('rejected', exc)
        return
    raise ValueError('mutation accepted')


if __name__ == '__main__':
    main()
