#!/usr/bin/env python3
"""RE-007 #3916. Spot genesis balance writes, static #115 checks and Rust replay."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
USERS, TOKENS = 0x3BF9360, 0x3BFBEF0
VALIDATE = 0x3BFA400
SLOTS = {0x64E7D28: VALIDATE, 0x64E7D38: USERS, 0x64E7D40: TOKENS,
         0x64DF9F0: 0x5C87D50, 0x64DF770: 0x1680BD0}
CALLERS = (0x55C8FE0, 0x55C9DD0, 0x2C55A20)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def inspect(bodies, starts, anchors):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    instructions = {}
    for start, body in bodies.items():
        decoded = list(cs.disasm(body, start))
        check(sum(i.size for i in decoded) == len(body), 'incomplete decode')
        instructions.update((i.address, i) for i in decoded)
        if start in (USERS, TOKENS):
            check({i.address for i in decoded if i.mnemonic == 'call'} ==
                  {a for a, op in anchors.items() if start <= a < start+len(body) and op.startswith('call ')},
                  'call inventory')
    for addr, expected in anchors.items():
        i = instructions[addr]
        check(i.mnemonic+' '+i.op_str == expected, hex(addr))
        if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
            check(i.operands[0].imm in starts, 'direct call does not name FDE')

    def rip(addr, op, dest):
        i = instructions[addr]
        check(i.mnemonic == op and i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
              and addr + i.size + i.disp == dest, 'reference '+hex(addr))

    for caller in CALLERS:
        for delta, slot in [(0x110, 0x64E7D28), (0x829, 0x64E7D38), (0x83D, 0x64E7D40)]:
            rip(caller + delta, 'call', slot)
    rip(0x3BFA4FC, 'lea', 0x7BAFA2)
    check(instructions[0x3BFA508].operands[-1].imm == 93, 'message length')
    check(instructions[0x3BFA516].disp == 0x4F0, 'validation map')
    for site in (0x3BF94FF, 0x3BFC06B):
        rip(site, 'mov', 0x64F01D8)
    for site in (0x3BF954C, 0x3BFC0B7):
        rip(site, 'call', 0x64DF9F0)
    for site in (0x3BF9585, 0x3BFC0EF):
        rip(site, 'call', 0x64DF770)
    return instructions


def verify_target():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, 'target')
    print(HERE.name, SHA, 'capstone', capstone.__version__)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    starts = {f['start']: f['end'] for f in eh_frame_records(data)[1]}
    sizes = {USERS: 555, TOKENS: 517, VALIDATE: 1039, **dict.fromkeys(CALLERS, 3558)}
    bodies = {}
    for addr, length in sizes.items():
        check(starts[addr] == addr+length, 'FDE range')
        pos = text['sh_offset'] + addr - text['sh_addr']
        bodies[addr] = data[pos:pos+length]
        print('FDE', hex(addr), length, hashlib.sha256(bodies[addr]).hexdigest())
    dyn = elf.get_section_by_name('.rela.dyn').data()
    bindings = [(p, kind, a) for p, kind, a in struct.iter_unpack('<QQq', dyn) if p in SLOTS]
    check(sorted(bindings) == sorted((p, 8, a) for p, a in SLOTS.items()), 'slot mismatch')
    check(all(dest in starts for dest in SLOTS.values()), 'indirect callee')
    ro = elf.get_section_by_name('.rodata')
    pos = ro['sh_offset'] + 0x7BAFA2 - ro['sh_addr']
    check(data[pos:pos+93] == b'cannot update blacklist users when either user_and_wei or existing_token_and_wei is non-empty',
          'validator message')
    anchors = {}
    for line in (HERE/'anchors.txt').read_text().splitlines():
        addr, expected = line.split(' ', 1)
        anchors[int(addr, 16)] = expected
    decoded = inspect(bodies, starts, anchors)
    for a, expected in anchors.items():
        print(hex(a), decoded[a].bytes.hex(), expected)
    for caller in CALLERS:
        for delta in (0x110, 0x829, 0x83D):
            i = decoded[caller+delta]
            print(hex(i.address), i.bytes.hex(), '->', hex(SLOTS[i.address+i.size+i.disp]))
    for addr in [0x3BF9374, 0x3BF93FD, 0x3BF943D, 0x3BF94FA, 0x3BF9509, 0x3BFBF8E,
                 0x3BFBFBE, 0x3BFC066, 0x3BFC075, 0x55C9809, 0x55C981D]:
        start = next(a for a in bodies if a <= addr < starts[a])
        damaged = bytearray(bodies[start])
        damaged[addr-start+decoded[addr].size-1] ^= 1
        try:
            inspect({**bodies, start: bytes(damaged)}, starts, anchors)
        except (ValueError, KeyError) as err:
            print('rejected mutation', hex(addr), err)
        else:
            raise ValueError('mutation accepted '+hex(addr))


def build():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        env = dict(os.environ, CARGO_HOME=tmp+'/cargo', CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL='0')
        cmd = ['cargo', '+1.95.0', 'test', '--offline', '--locked', '--release',
               '--manifest-path', 'src/clearinghouse/Cargo.toml', '--test', 'genesis_balance_writes']
        print('clean', *cmd, flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT, env=env)
        exe, = [p for p in sorted((Path(tmp)/'release/deps').glob('genesis_balance_writes-*')) if not p.suffix]
        return hashlib.sha256(exe.read_bytes()).hexdigest()


if __name__ == '__main__':
    (ROOT/'work').mkdir(exist_ok=True)
    verify_target()
    first, second = build(), build()
    print('Rust test executable hashes', first, second)
    check(first == second, 'non-deterministic builds')
