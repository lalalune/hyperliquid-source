"""Static RE-015 check, ELF VAs. Only the independent ranges.rs is run."""
import contextlib
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK = (1 << 64) - 1
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def decode(elf):
    # Both pinned CIEs encode initial_location as pcrel sdata4.
    frames = elf.get_section_by_name('.eh_frame')
    data = frames.data()
    text = elf.get_section_by_name('.text')
    code = text.data()
    ins = {}
    for va, start, size in [
        (0x115e648, 0x297b760, 341), (0x12a4e04, 0x446af70, 254),
        (0x11bfddc, 0x2f18a60, 416), (0x11bc2e4, 0x2ee5820, 253),
        (0x11bd108, 0x2eed5f0, 343), (0xe505f8, 0x3c07600, 416)
    ]:
        off = va - frames['sh_addr']
        length, back, rel, span = struct.unpack_from('<IIiI', data, off)
        cie = off + 4 - back
        encoding = {0xca6ed8: 16, 0x103d604: 24}[frames['sh_addr'] + cie]
        require(data[cie + encoding] == 0x1b and length >= 12, 'CIE/FDE')
        require((va + 8 + rel, span) == (start, size), 'extent')
        pos = start - text['sh_addr']
        raw = code[pos:pos + span]
        body = list(MD.disasm(raw, start))
        require(sum(i.size for i in body) == span, 'partial decode')
        ins.update((i.address, i) for i in body)
        print(f'FDE {va:#x} [{start:#x},{start+span:#x}) {hashlib.sha256(raw).hexdigest()}')
    return ins


def bindings(ins, rela):
    def block(pc, expected):
        for pattern in expected.split('|'):
            i = ins[pc]
            actual = (i.mnemonic + ' ' + i.op_str).strip()
            require(actual == pattern, (hex(pc), actual))
            print(f'{pc:x} {actual}')
            pc += i.size
        return pc

    def indirect(pc, slot, dest):
        i = ins[pc]
        mem = i.operands[0].mem
        require(i.mnemonic == 'call' and mem.base == X86_REG_RIP
                and pc + i.size + mem.disp == slot and rela[slot] == (8, dest),
                f'bad call binding {pc:#x}')
        print(f'{pc:x} call [{slot:#x}] RELATIVE {dest:#x}')

    block(0x297b76d,
          'mov r15, rdi|'
          'mov rbx, qword ptr [rsi]|'
          'mov r14, qword ptr [rsi + 8]|'
          'mov r12, qword ptr [rsi + 0x10]|'
          'cmp r12, 0x65|'
          'jb 0x297b7a0')
    block(0x297b7a0, 'mov r13, rdx|lea rsi, [rdx + 0x1330]|mov rdi, rsp|mov rdx, r14|mov rcx, r12')
    indirect(0x297b7b3, 0x64e6a68, 0x446af70)
    block(0x446aff5, 'mov r12, qword ptr [rsi + 8]')
    block(0x446afec, 'jmp 0x446b007')
    block(0x446b007, 'mov qword ptr [rbx + 8], r12|mov cx, 0x1a2|jmp 0x446b015')
    block(0x446b015, 'mov word ptr [rbx], cx')
    block(0x297b7b9,
          'movzx eax, word ptr [rsp]|'
          'cmp eax, 0x1a2|'
          'jne 0x297b81c|'
          'mov rsi, qword ptr [rsp + 8]|'
          'mov rdx, r13|'
          'add rdx, 0x90|'
          'mov rdi, rsp')
    indirect(0x297b7d6, 0x64e5090, 0x2f18a60)
    block(0x2f18a6c,
          'mov r14, rdx|'
          'mov r15, rsi|'
          'mov rbx, rdi|'
          'mov rax, qword ptr [rsi + 8]|'
          'mov rcx, qword ptr [rsi + 0x10]|'
          'shl rcx, 5|'
          'add rcx, rax')
    block(0x2f18a84,
          'mov qword ptr [rsp + 0x20], rax|'
          'mov qword ptr [rsp + 0x28], rcx|'
          'mov qword ptr [rsp + 0x30], 0|'
          'mov qword ptr [rsp + 0x38], rsi|'
          'mov qword ptr [rsp + 0x40], rsi|'
          'lea rdi, [rsp + 8]|'
          'lea rsi, [rsp + 0x20]|'
          'call 0x2ee5820')
    block(0x2f18b70,
          'lea rdi, [rsp + 0x90]|'
          'lea rsi, [rsp + 0x48]|'
          'call 0x2eed5f0|'
          'mov r15, qword ptr [r15 + 0x58]|'
          'add r14, 0x48|'
          'mov rdi, r14|'
          'mov rsi, r15')
    indirect(0x2f18b90, 0x64e4ec8, 0x3c07600)
    block(0x2f18b96,
          'mov rax, qword ptr [rsp + 0x18]|'
          'mov qword ptr [rbx + 0x10], rax|'
          'movups xmm0, xmmword ptr [rsp + 8]|'
          'movups xmmword ptr [rbx], xmm0|'
          'movups xmm0, xmmword ptr [rsp + 0x90]|'
          'movups xmm1, xmmword ptr [rsp + 0xa0]|'
          'movups xmmword ptr [rbx + 0x18], xmm0|'
          'movups xmmword ptr [rbx + 0x28], xmm1|'
          'mov qword ptr [rbx + 0x38], r15|'
          'mov rax, rbx')
    block(0x297b7dc,
          'movups xmm0, xmmword ptr [rsp]|'
          'movups xmm1, xmmword ptr [rsp + 0x10]|'
          'movups xmm2, xmmword ptr [rsp + 0x20]|'
          'movups xmm3, xmmword ptr [rsp + 0x30]')
    block(0x297b7ef,
          'movups xmmword ptr [r15 + 0x38], xmm3|'
          'movups xmmword ptr [r15 + 0x28], xmm2|'
          'movups xmmword ptr [r15 + 0x18], xmm1|'
          'movups xmmword ptr [r15 + 8], xmm0|'
          'mov word ptr [r15], 0x1a2')


def project(ins, fields, edges):
    """Evaluate only the integer data flow between collector calls, no native execution."""
    regs = {'r15': 0x1000, 'rsp': 0x2000}
    mem = dict(zip(range(0x1030, 0x1050, 8), fields))
    pc = 0x2f18ab0
    flags = {}
    for _ in range(64):
        if pc == 0x2f18b70:
            return tuple(mem[a] for a in range(0x2048, 0x2090, 8))
        i = ins[pc]
        op = i.mnemonic
        args = i.operands
        pc += i.size

        def reg(n):
            name = i.reg_name(n)
            return {'ecx': 'rcx', 'eax': 'rax', 'esi': 'rsi', 'edi': 'rdi',
                    'r8d': 'r8', 'dil': 'rdi', 'cl': 'rcx'}.get(name, name)

        def address(a):
            m = a.mem
            index = regs[reg(m.index)] if m.index else 0
            return (regs[reg(m.base)] + index * m.scale + m.disp) & MASK

        def read(a):
            if a.type == X86_OP_IMM:
                return a.imm
            if a.type == X86_OP_REG:
                return regs[reg(a.reg)] & ((1 << (8 * a.size)) - 1)
            return mem[address(a)]

        dst = args[0]
        if op.startswith('j'):
            taken = op == 'jmp' or flags[op]
            edges.add((i.address, taken))
            if taken:
                pc = read(dst)
            continue
        if op == 'neg':
            val = -read(dst)
            flags = {'jno': val != -(1 << 63)}
        elif op in ('test', 'cmp', 'sub'):
            x, y = map(read, args)
            val = x - y
            flags = {'je': (x & y) == 0 if op == 'test' else x == y,
                     'ja': x > y, 'ae': x >= y}
            if op != 'sub':
                continue
        elif op == 'setne':
            val = int(not flags['je'])
        elif op == 'xor':
            require(dst.reg == args[1].reg, 'not zeroing')
            val = 0
            flags = {'je': True}
        elif op == 'mov':
            val = read(args[1])
        elif op == 'lea':
            val = address(args[1])
        elif op == 'cmovae':
            val = read(args[1]) if flags['ae'] else read(dst)
        elif op == 'add':
            val = read(dst) + read(args[1])
            flags = {}
        else:
            raise ValueError(op)
        if dst.type == X86_OP_REG:
            name = reg(dst.reg)
            if dst.size == 1:
                # Only dil's low byte is consumed before edi is cleared.
                val |= regs.get(name, 0) & ~255
            regs[name] = val & ((1 << 32) - 1 if dst.size == 4 else MASK)
        else:
            mem[address(dst)] = val & MASK
    raise ValueError('unexpected control flow')


def compare(ins):
    cases = [(c, 0x40000, h, n) for c in range(1, 17)
             for h in range(c * 2) for n in range(c + 1)]
    cases += [(0, 8, 0, 0), (1 << 63, 0, 17, 99), (1 << 63, 25, 17, 99)]
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        exe = Path(tmp) / 'ranges'
        rust = ['rustc', '+1.95.0']
        print(subprocess.check_output(rust + ['-V'], text=True).strip())
        subprocess.run(rust + ['--edition=2021', PACKET / 'ranges.rs', '-o', exe], check=True)
        payload = ''.join(' '.join(map(str, row)) + '\n' for row in cases)
        rows = subprocess.check_output([exe], input=payload, text=True).splitlines()
    edges = set()
    for case, row in zip(cases, rows, strict=True):
        result = project(ins, case, edges)
        require(result == tuple(map(int, row.split())), (case, result, row))
        if case in cases[-3:] or case == (5, 0x40000, 9, 3):
            print(case, '=>', result)
    branches = {a for a in ins if 0x2f18ab0 <= a < 0x2f18b70
                and ins[a].mnemonic in ('je', 'jno', 'ja')}
    require(all((a, b) in edges for a in branches for b in [True, False]), 'branch')
    print(len(cases), 'nine-word matches, both edges at', sorted(map(hex, branches)))
    # Change the scale in the first range end LEA from 8 to 4.
    addr = 0x2f18b27
    raw = bytearray(ins[addr].bytes)
    raw[-1] ^= 0x40
    bad = dict(ins)
    bad[addr] = next(MD.disasm(bytes(raw), addr))
    case = (5, 0x40000, 9, 3)
    observed = project(bad, case, set())
    require(observed != project(ins, case, set()), 'stride corruption escaped')
    print('rejected', hex(addr), raw.hex(), bad[addr].op_str, observed)


def main():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        print('RE-015 #3921 node #115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
        elf = ELFFile(f)
        ins = decode(elf)
        rela = {a: (kind, value) for a, kind, value in
                struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                if a in (0x64e6a68, 0x64e5090, 0x64e4ec8)}
    bindings(ins, rela)
    bad = dict(rela)
    bad[0x64e4ec8] = (8, 0x3c07601)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            bindings(ins, bad)
    except ValueError as exc:
        require(str(exc) == 'bad call binding 0x2f18b90', exc)
        print('rejected classifier relocation +1:', exc)
    else:
        raise ValueError('shifted classifier accepted')
    compare(ins)


if __name__ == '__main__':
    main()
