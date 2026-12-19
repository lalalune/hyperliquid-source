#!/usr/bin/env python3
"""Re-derive RE-011-i3917-bridge-validator-set-dispatch from the pinned #115 binary.

0. 0x276c9d0, the MessagePack writer of ValidatorState, names the fields of
   the 0x48-byte value: "delegations", "hot_user" at +0x20, "cold_user" at
   +0x34 (each a 20-byte Address).
1. 0x36c7b30 (the rows of an epoch, `l1/src/staking.rs:239`) builds each
   48-byte row from a snapshot value: the saturating stake sum 0x4351de0 at
   row +0, the 20 bytes at value +0x20 (signer) at row +8 and the 20 bytes at
   value +0x34 (cold address) at row +0x1c; 0x9b without the epoch.
2. 0x4351de0 sums 0x20-byte (address, u64 at +0x18) rows with add/cmovb -1;
   the quorum's stake rows 0x3dd9480 call it too.
3. Both bridge handlers, 0x44d69f0 (arm 30) and 0x44d7f10 (arm 46), look up
   the voter at the selected epoch [history+0x58] through the slot of
   0x36ca5b0 first, call 0x36c7b30 through slot 0x64e8fa8 with the proposed
   epoch, and store 0x37 when the rows differ. In 0x44d69f0 the rows come
   after the recovery slot 0x1536a90. 0x44d7f10 compares the proposed epoch
   with the selected one (jbe = no-op), and after 0x3f0e920 returns 1 stores
   the proposed epoch at [history+0x58] (0x44d80da), then calls 0x368a570.
4. Mutation controls: one byte flipped in each checked instruction is
   rejected.
"""
import hashlib
import io
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# Function start -> FDE end.
FDES = {0x276c9d0: 0x276cc24, 0x36c7b30: 0x36c7f6d, 0x3dd9480: 0x3dd99d3, 0x4351de0: 0x4351f56, 0x44d69f0: 0x44d7210, 0x44d7f10: 0x44d83e2}

# (address, mnemonic, operands); 'slot:X' means a call through a RELATIVE slot whose addend is X.
CHECKS = {
    # The MessagePack writer of ValidatorState (RE-008-i3928-staking-validator-rmp): the
    # field names of the value at +0x00, +0x20 and +0x34.
    0x276c9d0: [
        (0x276ca46, 'lea', 'rip:0x5f62fd'),
        (0x276ca4d, 'mov', 'edx, 0xb'),
        (0x276cb4b, 'lea', 'rip:0x459800'),
        (0x276cb52, 'mov', 'edx, 8'),
        (0x276cb69, 'lea', 'r8, [r14 + 0x20]'),
        (0x276cb6d, 'lea', 'rip:0x5ed201'),
        (0x276cb7f, 'call', '0x2277b70'),
        (0x276cb91, 'lea', 'rip:0x5f7167'),
        (0x276cb98, 'mov', 'edx, 9'),
        (0x276cbab, 'add', 'r14, 0x34'),
        (0x276cbaf, 'lea', 'rip:0x5ed201'),
        (0x276cbc1, 'mov', 'r8, r14'),
        (0x276cbc4, 'call', '0x2277b70'),
    ],
    0x36c7b30: [
        (0x36c7c0e, 'mov', 'word ptr [r12], 0x9b'),
        (0x36c7cfe, 'lea', 'rbx, [rsp + 0x100]'),
        (0x36c7d1a, 'lea', 'rbp, [rsp + 0xf8]'),
        (0x36c7d93, 'mov', 'eax, dword ptr [rdx + 0x30]'),
        (0x36c7d9d, 'movups', 'xmm0, xmmword ptr [rdx + 0x20]'),
        (0x36c7da6, 'movups', 'xmm0, xmmword ptr [rdx + 0x34]'),
        (0x36c7db2, 'mov', 'eax, dword ptr [rdx + 0x44]'),
        (0x36c7ea9, 'call', '0x4351de0'),
        (0x36c7eae, 'mov', 'qword ptr [rsp + 0xf8], rax'),
        (0x36c7ebd, 'mov', 'dword ptr [rbx + 0x10], eax'),
        (0x36c7ec5, 'movups', 'xmmword ptr [rbx], xmm0'),
        (0x36c7ecf, 'mov', 'dword ptr [rbx + 0x24], eax'),
        (0x36c7eda, 'movups', 'xmmword ptr [rbx + 0x14], xmm0'),
        (0x36c7ee1, 'mov', 'rsi, rbp'),
        (0x36c7ee4, 'call', '0x3901070'),
        (0x36c7f19, 'mov', 'word ptr [r12], 0x1a2'),
    ],
    0x3dd9480: [
        (0x3dd95e1, 'call', '0x4351de0'),
    ],
    0x4351de0: [
        (0x4351e31, 'mov', 'rcx, 0xffffffffffffffff'),
        (0x4351e40, 'add', 'rbx, qword ptr [rdx + 0x18]'),
        (0x4351e47, 'cmovb', 'rdx, rcx'),
        (0x4351e4b, 'cmovb', 'rbx, rdx'),
        (0x4351f22, 'add', 'rbx, qword ptr [rdx]'),
        (0x4351f28, 'cmovb', 'rax, r12'),
        (0x4351f2c, 'cmovb', 'rbx, rax'),
    ],
    0x44d69f0: [
        (0x44d6a12, 'mov', 'rcx, qword ptr [r9 + 0x58]'),
        (0x44d6a21, 'call', 'slot:0x36ca5b0'),
        (0x44d6a46, 'cmp', 'eax, 0x1a2'),
        (0x44d6dab, 'call', 'slot:0x1536a90'),
        (0x44d6e8d, 'mov', 'word ptr [rbx], 0x12e'),
        (0x44d6ea7, 'mov', 'rdx, r12'),
        (0x44d6eaa, 'call', 'slot:0x36c7b30'),
        (0x44d6eb5, 'cmp', 'eax, 0x1a2'),
        (0x44d6eee, 'call', '0x392b930'),
        (0x44d6f0a, 'cmp', 'r12, r13'),
        (0x44d6f10, 'mov', 'ax, 0x37'),
    ],
    0x44d7f10: [
        (0x44d7f21, 'mov', 'r15, r8'),
        (0x44d7f2d, 'mov', 'r12, qword ptr [r8 + 0x58]'),
        (0x44d7f3c, 'mov', 'rcx, r12'),
        (0x44d7f3f, 'call', 'slot:0x36ca5b0'),
        (0x44d7f64, 'cmp', 'eax, 0x1a2'),
        (0x44d7fbb, 'call', 'slot:0x364cc80'),
        (0x44d7ff2, 'mov', 'r13, qword ptr [rsp + 0xe8]'),
        (0x44d7fff, 'mov', 'rsi, r15'),
        (0x44d8002, 'mov', 'rdx, r13'),
        (0x44d8005, 'call', 'slot:0x36c7b30'),
        (0x44d8010, 'cmp', 'eax, 0x1a2'),
        (0x44d8045, 'call', '0x392b930'),
        (0x44d8067, 'mov', 'ax, 0x37'),
        (0x44d807c, 'cmp', 'r13, r12'),
        (0x44d807f, 'jbe', '0x44d8125'),
        (0x44d80c1, 'call', '0x3f0e920'),
        (0x44d80c6, 'cmp', 'rax, 1'),
        (0x44d80ca, 'jne', '0x44d8125'),
        (0x44d80da, 'mov', 'qword ptr [r15 + 0x58], r13'),
        (0x44d8105, 'call', '0x368a570'),
    ],
}

# Bytes at the targets of the lea rows above (lengths from the mov edx rows).
STRINGS = {0x5f62fd: b'delegations', 0x459800: b'hot_user', 0x5f7167: b'cold_user', 0x5ed201: b'Address'}


class Image:
    def __init__(self, data, rela=None):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.loads = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rela = rela if rela is not None else {}
        for sec in self.elf.iter_sections() if rela is None else ():
            if sec.name == '.rela.dyn':
                for r in sec.iter_relocations():
                    if r['r_info_type'] == 8:  # R_X86_64_RELATIVE
                        self.rela[r['r_offset']] = r['r_addend']

    def offset(self, va):
        for s in self.loads:
            if s['p_vaddr'] <= va < s['p_vaddr'] + s['p_filesz']:
                return s['p_offset'] + va - s['p_vaddr']
        raise ValueError(hex(va))

    def read(self, va, n):
        off = self.offset(va)
        return self.data[off:off + n]

    def fde_extent(self, start):
        """Binary-search table of .eh_frame_hdr, then the FDE's pc_begin/pc_range."""
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        base = hdr['sh_addr']
        raw = self.read(base, hdr['sh_size'])
        if tuple(raw[:4]) != (1, 0x1b, 0x03, 0x3b):
            raise ValueError('unexpected .eh_frame_hdr encoding')
        count = struct.unpack_from('<I', raw, 8)[0]
        lo, hi = 0, count
        while lo < hi:
            mid = (lo + hi) // 2
            if base + struct.unpack_from('<i', raw, 12 + 8 * mid)[0] < start:
                lo = mid + 1
            else:
                hi = mid
        loc, fde = struct.unpack_from('<ii', raw, 12 + 8 * lo)
        if base + loc != start:
            return None
        pc_begin, pc_range = struct.unpack('<iI', self.read(base + fde + 8, 8))
        if base + fde + 8 + pc_begin != start:
            raise ValueError('FDE pc_begin mismatch')
        return start, start + pc_range


def check(image, start):
    end = FDES[start]
    if image.fde_extent(start) != (start, end):
        return f'{start:#x}: FDE {image.fde_extent(start)}'
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {i.address: i for i in md.disasm(image.read(start, end - start), start)}
    if sum(i.size for i in ins.values()) != end - start:
        return f'{start:#x}: decode gap'
    for at, mnemonic, ops in CHECKS[start]:
        i = ins.get(at)
        if i is None:
            return f'{at:#x}: no instruction boundary'
        if ops.startswith('rip:'):
            if i.mnemonic != 'lea' or '[rip ' not in i.op_str:
                return f'{at:#x}: {i.mnemonic} {i.op_str}'
            sign = -1 if '[rip - ' in i.op_str else 1
            target = at + i.size + sign * int(i.op_str.split('[rip ')[1][2:-1], 16)
            if target != int(ops[4:], 16) or image.read(target, len(STRINGS[target])) != STRINGS[target]:
                return f'{at:#x}: lea target {target:#x}'
        elif ops.startswith('slot:'):
            if i.mnemonic != 'call' or not i.op_str.startswith('qword ptr [rip + '):
                return f'{at:#x}: {i.mnemonic} {i.op_str}'
            slot = at + i.size + int(i.op_str[len('qword ptr [rip + '):-1], 16)
            if image.rela.get(slot) != int(ops[5:], 16):
                return f'{at:#x}: slot {slot:#x} -> {image.rela.get(slot)}'
        elif (i.mnemonic, i.op_str) != (mnemonic, ops):
            return f'{at:#x}: {i.mnemonic} {i.op_str}'
    return None


def main():
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit('binary digest mismatch')
    image = Image(data)
    for start in FDES:
        error = check(image, start)
        if error:
            raise SystemExit(error)
    total = sum(len(rows) for rows in CHECKS.values())
    print(f'{len(FDES)} FDEs, {total} instructions: ValidatorState is delegations +0x00, hot_user +0x20, cold_user +0x34;')
    print('rows of 0x36c7b30 are (sum 0x4351de0 of the delegations, hot_user, cold_user);')
    print('0x44d69f0 and 0x44d7f10: voter at [history+0x58] first, then 0x36c7b30(proposed epoch), 0x37 on a difference;')
    print('0x44d7f10: no-op at epoch <= selected, [history+0x58] = proposed epoch after a quorum (0x44d80da)')

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rejected = 0
    for start, rows in CHECKS.items():
        for at, _, _ in rows:
            i = next(md.disasm(image.read(at, 16), at))
            mutated = bytearray(data)
            mutated[image.offset(at + i.size - 1)] ^= 0x01
            # The mutations are in .text, so the relocations stay those of the original.
            if check(Image(bytes(mutated), image.rela), start) is None:
                raise SystemExit(f'mutation at {at:#x} accepted')
            rejected += 1
    print(f'{rejected}/{total} single-byte mutations rejected')


if __name__ == '__main__':
    sys.exit(main())
