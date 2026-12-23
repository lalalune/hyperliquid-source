"""RE-006 #3915. Static byte provenance for two selected normal CFG paths."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x55defd0, 0x55e16ca
DRIVER = 0x4dd2ca0
COPY, GATE = 0x64df508, 0x64e64a0
SIDE = 0x20000
MASK = (1 << 64) - 1


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(raw, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address: i for i in md.disasm(raw, start)}
    require(sum(i.size for i in code.values()) == len(raw), 'partial decode')
    return code


def inspect(f):
    require(hashlib.file_digest(f, 'sha256').hexdigest() == DIGEST, 'digest')
    print('RE-006 #3915 node115', DIGEST)
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    eh = elf.get_section_by_name('.eh_frame')
    frames = eh.data()
    cie = 0x103d604 - eh['sh_addr']
    require(frames[cie+4:cie+18] == bytes.fromhex('00000000017a504c520001781007')
            and frames[cie+24] == 0x1b, 'zPLR pcrel sdata4')
    for va, start, end in [(0x12f9b14, DRIVER, 0x4dd317a),
                           (0x135e300, START, END)]:
        size, back, rel, length = struct.unpack_from('<IIiI', frames, va-eh['sh_addr'])
        require((size, va+4-back, va+8+rel, length) ==
                (80, 0x103d604, start, end-start), 'FDE')
        f.seek(text['sh_offset'] + start - text['sh_addr'])
        raw = f.read(length)
        code = decode(raw, start)
        print(f'FDE {va:#x} [{start:#x},{end:#x}) {length}B {len(code)} insns')
        if start == DRIVER:
            require(code[0x4dd2cb1].op_str == 'qword ptr [rsp], rcx'
                    and code[0x4dd2cb1].mnemonic == 'mov', 'driver save')
    rel = elf.get_section_by_name('.rela.dyn')
    rows = [(a, v & 0xffffffff, v >> 32, k)
            for a, v, k in struct.iter_unpack('<QQq', rel.data()) if a in (COPY, GATE)]
    require(sorted(rows) == [(COPY, 6, 7, 0), (GATE, 8, 0, 0x3bf4fa0)]
            and elf.get_section(rel['sh_link']).get_symbol(7).name == 'memcpy', 'slots')
    print('GLOB_DAT 0x64df508 memcpy; RELATIVE 0x64e64a0 -> 0x3bf4fa0')
    return raw, code


def scalar(n, width=8):
    return tuple((n >> (8*j)) & 255 for j in range(width))


def number(seq):
    return int.from_bytes(bytes(seq), 'little')


def trace(code, tag, flag, accepted):
    # Payload labels exceed 255 so an accidental use as an integer fails.
    payload = tuple(range(1000, 1255))
    regs = {'rsp': scalar(0), 'r12': scalar(tag), 'rbx': scalar(7), 'rbp': scalar(8)}
    mem = {}

    def put(p, seq):
        mem.update(enumerate(seq, p))

    def get(p, n):
        return tuple(mem[j] for j in range(p, p+n))

    put(0x98a, payload)
    put(0x521, (3000,) * 7)  # unassigned suffix of the 0x10f copy
    put(0x30, scalar(0x72, 4))
    put(0x1b8, scalar(0x1234))
    put(0x2f, (flag,))
    put(0x240, scalar(3))
    put(0x230, scalar(6))
    put(0x260, (2000,) * 20)
    put(0x80, scalar(SIDE))
    put(SIDE, scalar(0))
    put(COPY, scalar(COPY))
    put(GATE, scalar(GATE))
    aliases = {'eax': 'rax', 'al': 'rax', 'edx': 'rdx'}

    def address(op):
        m = op.mem
        require(not m.index and not m.segment, 'address mode')
        base = ins.reg_name(m.base)
        return ((next_pc if base == 'rip' else number(regs[base])) + m.disp) & MASK

    def read(op):
        if op.type == X86_OP_IMM:
            return scalar(op.imm, op.size)
        if op.type == X86_OP_REG:
            name = ins.reg_name(op.reg)
            return regs[aliases.get(name, name)][:op.size]
        require(op.type == X86_OP_MEM, 'operand')
        return get(address(op), op.size)

    pc = 0x55e02eb
    copies = []
    gated = False
    for _ in range(150):
        if pc in (0x55e12e6, 0x55e1473):
            return pc, gated, copies
        ins = code[pc]
        next_pc = pc + ins.size
        op = ins.operands
        name = ins.mnemonic
        if name in ('mov', 'movabs', 'movzx', 'movupd', 'movapd', 'lea'):
            val = scalar(address(op[1])) if name == 'lea' else read(op[1])
            if op[0].type == X86_OP_MEM:
                put(address(op[0]), val)
            else:
                reg = ins.reg_name(op[0].reg)
                require(reg != 'al', 'partial destination')
                regs[aliases.get(reg, reg)] = val + (0,) * (8-len(val))
        elif name in ('cmp', 'test'):
            a, b = map(number, map(read, op))
            equal = a == b if name == 'cmp' else (a & b) == 0
            below = a < b if name == 'cmp' else False
        elif name == 'neg':
            a = number(read(op[0]))
            overflow = a == 1 << 63
            regs[ins.reg_name(op[0].reg)] = scalar(-a)
        elif name in ('jb', 'je', 'jne', 'jo', 'jmp'):
            if (name == 'jmp' or name == 'jb' and below or name == 'je' and equal
                    or name == 'jne' and not equal or name == 'jo' and overflow):
                next_pc = op[0].imm
        elif name == 'call':
            target = number(read(op[0]))
            dst, src, size = (number(regs[r]) for r in ('rdi', 'rsi', 'rdx'))
            if target == DRIVER:
                require(pc == 0x55e15ab and number(regs['rcx']) == 0x798, 'driver')
                require(get(0x798, 176) == scalar(tag)+(0x72,)+payload[:167], 'element')
                require(get(SIDE, 56) == payload[167:223], 'side')
                require(number(regs['r13']) == 0x1234, 'saved qword')
                return pc, gated, copies
            if target == COPY:
                require(abs(dst-src) >= size and max(dst, src)+size <= 0xb88, 'copy bounds')
                put(dst, get(src, size))
                copies.append(f'{pc:x}:{src:x}>{dst:x}/{size:x}')
            else:
                require(target == GATE and pc == 0x55e137d and src == 0x410
                        and get(src, 20) == (2000,)*20, 'gate')
                gated = True
            for r in ('rax', 'rcx', 'rdi', 'rsi', 'rdx', 'xmm0', 'xmm1', 'xmm2'):
                regs.pop(r, None)
            if target == GATE:
                regs['rax'] = scalar(accepted)
        else:
            raise ValueError(hex(pc))
        pc = next_pc
    raise ValueError('path limit')


def main():
    with Path('artifacts/node/115/hl-node').open('rb') as f:
        raw, code = inspect(f)
    for tag, flag, result, stop, gated in [
        (1, 0, 0, 0x55e15ab, False), (1, 1, 1, 0x55e15ab, True),
        (1, 1, 0, 0x55e1473, True), (2, 1, 1, 0x55e12e6, False),
        (3, 1, 1, 0x55e12e6, False), (4, 1, 1, 0x55e12e6, False)
    ]:
        pc, used, copies = trace(code, tag, flag, result)
        require((pc, used) == (stop, gated), 'branch')
        print(f'tag={tag} flag={flag} gate={result if used else "-"} stop={pc:#x}')
        if pc == 0x55e15ab:
            print(*copies)
            print('rcx=sp+798 [8+1+167] side=[167,223) verified')
    # Mutate actual decoded immediate after authentication, before replay.
    for site, flag, length, expected in [
        (0x55e13b0, 1, 0xdf, 'side'), (0x55e13e5, 0, 0xdf, 'side'),
        (0x55e141d, 1, 0xa7, 'element')
    ]:
        bad = bytearray(raw)
        pos = site - START + code[site].imm_offset
        require(bad[pos] == length, 'mutation site')
        bad[pos] -= 1
        try:
            trace(decode(bytes(bad), START), 1, flag, 1)
        except ValueError as exc:
            require(str(exc) == expected, 'unexpected rejection')
            print(f'REJECT {site:#x} {length:x}->{length-1:x}: {expected} byte mismatch')
        else:
            raise ValueError('corruption survived')


if __name__ == '__main__':
    main()
