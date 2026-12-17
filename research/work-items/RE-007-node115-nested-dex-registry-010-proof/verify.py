"""Offline RE-007 #3920. Follow the selected tag-16 path in two ELF dispatchers."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import platform

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SLOT = 0x64e6a68
LOOKUP = 0x446af70
CASES = (
    (0x55aca20, 0x1330, 0x926c08, 0x55a8820),
    (0x55b2720, 0x7c0, 0x92729c, 0x55a72e0),
)
# FDE VA, exclusive end. Decode the actual signed PC-relative range below.
FRAMES = {
    LOOKUP: (0x12a4e04, 0x446b06e),
    0x55aca20: (0x135c0c8, 0x55b271b),
    0x55b2720: (0x135c4d8, 0x55b841b),
    0x55a8820: (0x135bedc, 0x55a9d56),
    0x55a72e0: (0x135be70, 0x55a8816),
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(elf, start, report):
    fde, end = FRAMES[start]
    eh = elf.get_section_by_name('.eh_frame')
    off = fde - eh['sh_addr']
    data = eh.data()
    length, back, delta, size = unpack_from('<IIii', data, off)
    cie = off + 4 - back
    check(12 <= length <= len(data) - off - 4 and 0 <= cie < off, 'FDE extent')
    check(data[cie+4:cie+19] == bytes(4) + b'\x01zPLR\0\x01\x78\x10\x07\x9b'
          and data[cie+23] == 0x1b, 'CIE PC-relative sdata4')
    check((fde+8+delta, size) == (start, end-start), 'FDE range')
    text = elf.get_section_by_name('.text')
    pos = start - text['sh_addr']
    check(0 <= pos <= text['sh_size'] - size, 'text bounds')
    elf.stream.seek(text['sh_offset'] + pos)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(elf.stream.read(size), start)}
    check(sum(i.size for i in ins.values()) == size, 'incomplete decode')
    if report:
        print(f'FDE {fde:#x} [{start:#x},{end:#x}) {len(ins)} instructions')
    return ins


class PathCheck:
    def __init__(self, ins, pc):
        self.ins = ins
        self.pc = pc

    def take(self, *expected):
        for want in expected:
            check(self.pc in self.ins, f'not a boundary {self.pc:#x}')
            i = self.ins[self.pc]
            got = i.mnemonic + ' ' + i.op_str
            check(got == want, f'{self.pc:#x}: expected {want}, found {got}')
            self.pc += i.size

    def edge(self, op, dest, taken=True):
        self.take(f'{op} {dest:#x}')
        check(dest in self.ins, 'edge outside decoded FDE')
        if taken:
            self.pc = dest

    def rip(self, op, addr):
        i = self.ins[self.pc]
        disp = addr - self.pc - i.size
        sign = '+' if disp >= 0 else '-'
        self.take(f'{op}[rip {sign} {abs(disp):#x}]')

    def switch(self, elf, base, key, expected, first=False):
        self.rip('lea rax, ' if first else 'lea rcx, ', base)
        if first:
            self.take('movsxd rcx, dword ptr [rax + r12*4]', 'add rcx, rax',
                      'mov qword ptr [rsp + 0x10], r8', 'jmp rcx')
        else:
            self.take('movsxd rax, dword ptr [rcx + rax*4]', 'add rax, rcx', 'jmp rax')
        ro = elf.get_section_by_name('.rodata')
        off = base + key*4 - ro['sh_addr']
        check(0 <= off <= ro['sh_size']-4, 'table extent')
        elf.stream.seek(ro['sh_offset']+off)
        self.pc = base + unpack_from('<i', elf.stream.read(4))[0]
        check(self.pc == expected and self.pc in self.ins, 'switch target')


def trace(elf, start, registry, table, helper, report=True):
    p = PathCheck(decode(elf, start, report), start)
    take = p.take
    # Corresponding instruction coordinates in the two dispatcher copies.
    def at(va):
        return start + (va - 0x55aca20)

    take(*(f'push {r}' for r in ('rbp', 'r15', 'r14', 'r13', 'r12', 'rbx')),
         'sub rsp, 0x748', 'mov r8, rcx', 'mov qword ptr [rsp + 0x20], rdi',
         'mov eax, dword ptr [rdx + 0x10]', 'mov dword ptr [rsp + 0x2e0], eax',
         'movdqu xmm0, xmmword ptr [rdx]', 'movdqa xmmword ptr [rsp + 0x2d0], xmm0',
         'movzx r12d, byte ptr [rcx]', 'mov ebp, 8')
    p.switch(elf, table, 16, at(0x55acb37), True)
    take('mov rcx, qword ptr [r8 + 0x18]', 'cmp rcx, 0x64')
    p.edge('jbe', at(0x55ad029))
    take('mov qword ptr [rsp + 0x48], rdx', 'mov qword ptr [rsp + 0x50], rsi',
         f'add rsi, {registry:#x}', 'mov rdx, qword ptr [r8 + 0x10]')
    for offset in (0x1c, 0x30, 0xc, 0x38, 0x68, 0x2c, 0x28):
        take('mov al, 1', f'mov dword ptr [rsp + {offset:#x}], eax')
        if offset == 0x1c:
            take('lea rdi, [rsp + 0x70]')
    take('mov bl, 1', 'mov r13b, 1', 'mov r14b, 1')
    first = p.pc
    p.rip('call qword ptr ', SLOT)
    take('movzx r13d, word ptr [rsp + 0x70]', 'cmp r13d, 0x1a2')
    p.edge('jne', at(0x55ad27c), False)
    take('mov rbx, qword ptr [rsp + 0x78]', 'movabs rax, 0x8000000000000000',
         'cmp qword ptr [rbx + 0x378], rax')
    p.edge('jne', at(0x55ad4b2))
    take('movzx eax, byte ptr [rbx + 0x468]')
    p.switch(elf, table+0x48, 1, at(0x55ad56a))
    take('lea r14, [rbx + 0x378]', 'mov r13d, 8', 'mov cl, 0x15',
         'xor r15d, r15d', 'mov qword ptr [rsp + 0x30], 0')
    p.edge('jmp', at(0x55ad75a))
    take('mov rdi, qword ptr [rbx + 0x4a0]', 'movdqu xmm0, xmmword ptr [rdi + 0x70]',
         'movd xmm1, dword ptr [rdi + 0x80]', 'movd xmm2, dword ptr [rsp + 0x2e0]',
         'pcmpeqb xmm0, xmmword ptr [rsp + 0x2d0]', 'pcmpeqb xmm2, xmm1',
         'pand xmm0, xmm2', 'pmovmskb eax, xmm0', 'cmp eax, 0xffff')
    p.edge('je', at(0x55ad972))
    take('mov qword ptr [rsp + 0x38], r15', 'mov qword ptr [rsp + 0x308], rbx',
         'mov r12, qword ptr [rbx + 0x50]', 'shl qword ptr [rsp + 0x30], 3',
         'xor ebp, ebp', 'lea r15, [rsp + 0x70]', 'cmp qword ptr [rsp + 0x30], rbp')
    p.edge('je', at(0x55ad9dc))
    take('mov rsi, qword ptr [rsp + 0x38]', 'test rsi, rsi')
    p.edge('je', at(0x55ad9f5))
    take('movabs rax, 0x8000000000000000', 'cmp qword ptr [r14], rax',
         'mov r14, qword ptr [rsp + 0x308]')
    p.edge('jne', at(0x55adaf2))
    take('mov rax, qword ptr [r14 + 0x4a0]', 'movzx ecx, word ptr [rax + 0x74]',
         'mov word ptr [rsp + 0x44], cx', 'mov ecx, dword ptr [rax + 0x70]',
         'mov dword ptr [rsp + 0x40], ecx', 'mov rcx, qword ptr [rax + 0x76]',
         'mov edx, dword ptr [rax + 0x7e]', 'movzx eax, word ptr [rax + 0x82]',
         'shl rax, 0x20', 'or rax, rdx', 'movzx edx, word ptr [rsp + 0x44]',
         'mov esi, dword ptr [rsp + 0x40]', 'mov dword ptr [rsp + 0x2bc], esi',
         'mov word ptr [rsp + 0x2c0], dx', 'mov qword ptr [rsp + 0x2c2], rcx',
         'mov dword ptr [rsp + 0x2ca], eax', 'shr rax, 0x20',
         'mov word ptr [rsp + 0x2ce], ax', 'mov r10, qword ptr [rsp + 0x10]',
         'movzx eax, byte ptr [r10]')
    p.switch(elf, table+0xa0, 16, at(0x55adced))
    take('mov rcx, qword ptr [r10 + 0x18]', 'mov qword ptr [rsp + 0x260], rcx',
         'movups xmm0, xmmword ptr [r10 + 8]', 'movaps xmmword ptr [rsp + 0x250], xmm0',
         'mov r15, qword ptr [r10 + 0x20]', 'mov r12, qword ptr [r10 + 0x28]',
         'mov rbx, qword ptr [r10 + 0x30]', 'mov r13, qword ptr [r10 + 0x38]',
         'mov rbp, qword ptr [r10 + 0x40]', 'mov rax, qword ptr [r10 + 0x68]',
         'mov qword ptr [rsp + 0x1b0], rax', 'movups xmm0, xmmword ptr [r10 + 0x58]',
         'movaps xmmword ptr [rsp + 0x1a0], xmm0', 'movdqu xmm0, xmmword ptr [r10 + 0x48]',
         'movdqa xmmword ptr [rsp + 0x190], xmm0', 'cmp rcx, 0x64')
    p.edge('jbe', at(0x55aef4f))
    take('mov r14, qword ptr [rsp + 0x50]', f'lea rsi, [r14 + {registry:#x}]',
         'mov rdx, qword ptr [rsp + 0x258]', 'lea rdi, [rsp + 0xf0]')
    second = p.pc
    p.rip('call qword ptr ', SLOT)
    take('movzx eax, word ptr [rsp + 0xf0]', 'cmp eax, 0x1a2')
    p.edge('jne', at(0x55afbf4), False)
    take('cmp rbx, 0x65')
    p.edge('jb', at(0x55b0111))
    take('mov rax, qword ptr [rsp + 0xf8]', 'mov rdx, qword ptr [rax + 0x50]',
         'mov qword ptr [rsp + 0x370], r15', 'mov qword ptr [rsp + 0x378], r12',
         'mov qword ptr [rsp + 0x380], rbx', 'mov qword ptr [rsp + 0x70], r13',
         'mov qword ptr [rsp + 0x78], rbp', 'movdqa xmm0, xmmword ptr [rsp + 0x190]',
         'movdqa xmm1, xmmword ptr [rsp + 0x1a0]', 'movdqu xmmword ptr [rsp + 0x80], xmm0',
         'movdqu xmmword ptr [rsp + 0x90], xmm1', 'mov rax, qword ptr [rsp + 0x1b0]',
         'mov qword ptr [rsp + 0xa0], rax', 'lea rdi, [rsp + 0xf0]',
         'lea rcx, [rsp + 0x370]', 'lea r8, [rsp + 0x70]', 'mov rsi, r14')
    call = p.pc
    take(f'call {helper:#x}', 'cmp word ptr [rsp + 0xf0], 0x1a2')
    p.edge('jne', at(0x55b04ae), False)

    # Alternate static edges, independent of feasibility after the first lookup.
    p.pc = at(0x55afbf4)
    take('movzx ecx, word ptr [rsp + 0xf6]', 'mov rdx, qword ptr [rsp + 0x20]',
         'mov word ptr [rdx + 0x16], cx', 'mov ecx, dword ptr [rsp + 0xf2]',
         'mov dword ptr [rdx + 0x12], ecx', 'mov rcx, qword ptr [rsp + 0xf8]')
    for k in (0x20, 0x30, 0x40, 0x50, 0x60, 0x10):
        op = 'movdqa' if k == 0x10 else 'movaps'
        take(f'{op} xmm0, xmmword ptr [rsp + {0xf0+k:#x}]',
             f'{op} xmmword ptr [rdx + {0x10+k:#x}], xmm0')
    take('mov word ptr [rdx + 0x10], ax', 'mov qword ptr [rdx + 0x18], rcx',
         'mov byte ptr [rdx], 0xf')
    p.pc = at(0x55aef8e)
    take('test r15, r15')
    p.edge('je', at(0x55aefa1), False)
    take('mov rdi, r12', 'mov rsi, r15', 'xor edx, edx')
    p.rip('call qword ptr ', 0x64df4a0)
    check(p.pc == at(0x55aefa1), 'length error join')
    take('mov rax, qword ptr [rsp + 0x20]', 'mov qword ptr [rax + 0x28], rbx',
         'mov word ptr [rax + 0x10], 0x158', 'mov byte ptr [rax], 0xf')

    h = PathCheck(decode(elf, helper, report), helper)
    h.take(*(f'push {r}' for r in ('rbp', 'r15', 'r14', 'r13', 'r12', 'rbx')),
           'sub rsp, 0x488', 'mov r14, r8', 'mov rbx, rcx',
           f'cmp rdx, qword ptr [rsi + {registry+16:#x}]')
    h.edge('jae', helper+0x1223, False)
    h.take('mov rbp, rsi', 'mov r12, rdi', 'mov qword ptr [rsp + 0x238], rdx',
           'imul r13, rdx, 0x510', f'mov r15, qword ptr [rsi + {registry+8:#x}]',
           'add r15, r13')
    if report:
        print(f'tables {table:#x}[16] {table+72:#x}[1] {table+160:#x}[16]')
        print(f'owner+{registry:#x} lookups {first:#x} {second:#x} -> row2+0x50 '
              f'-> {call:#x} calls {helper:#x}, stride 0x510')
        print(f'error copy {at(0x55afbf4):#x} 112 bytes; length error stores {at(0x55aefa1):#x}')


def main():
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(sha256(raw).hexdigest() == SHA, 'target digest')
    print('RE-007 #3920 node #115', SHA)
    print('Python', platform.python_version(), 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    stream = BytesIO(raw)
    elf = ELFFile(stream)
    rel = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] == SLOT]
    check(len(rel) == 1 and rel[0]['r_info'] == 8 and rel[0]['r_addend'] == LOOKUP,
          'lookup RELATIVE')
    print(f'RELATIVE {SLOT:#x} -> {LOOKUP:#x}')
    name = PathCheck(decode(elf, LOOKUP, True), LOOKUP)
    name.take(*(f'push {r}' for r in ('rbp', 'r15', 'r14', 'r13', 'r12', 'rbx')),
              'sub rsp, 0x78', 'mov rbx, rdi', 'test rcx, rcx')
    name.edge('je', 0x446afee, False)
    name.take('mov r14, rcx', 'mov rax, qword ptr [rsi + 0x10]', 'mov cx, 0x156',
              'test rax, rax')
    name.edge('je', 0x446b015, False)
    name.take('mov r15, rdx', 'mov r12, qword ptr [rsi + 8]', 'imul r13, rax, 0x510',
              'xor ebp, ebp')
    name.edge('jmp', 0x446afc0)
    name.take('cmp rbp, qword ptr [r12 + 0x378]')
    name.edge('jo', 0x446afb0, False)
    name.take('mov rax, qword ptr [r12 + 0x4a0]', 'cmp qword ptr [rax + 0x10], r14')
    name.edge('jne', 0x446afb0, False)
    name.take('mov rdi, qword ptr [rax + 8]', 'mov rsi, r15', 'mov rdx, r14')
    name.rip('call qword ptr ', 0x64df9f8)
    name.take('test eax, eax')
    name.edge('jne', 0x446afb0, False)
    name.edge('jmp', 0x446b007)
    name.take('mov qword ptr [rbx + 8], r12', 'mov cx, 0x1a2')
    name.edge('jmp', 0x446b015)
    name.take('mov word ptr [rbx], cx')
    for case in CASES:
        trace(elf, *case)

    # Damage only a private in-memory copy after authentication. Require a
    # specific semantic rejection, not a file hash failure or decode exception.
    text = elf.get_section_by_name('.text')
    for case, va, old, new, expected in (
        (CASES[0], 0x55aef7f, 0x85, 0x84, 'expected jne'),
        (CASES[1], 0x55b5e1c, 0x50, 0x58, 'expected mov rdx'),
    ):
        pos = va - text['sh_addr'] + text['sh_offset']
        check(raw[pos] == old, 'control location')
        stream.seek(pos)
        stream.write(bytes([new]))
        try:
            trace(elf, *case, report=False)
        except ValueError as exc:
            check(expected in str(exc), str(exc))
            print(f'REJECT {va:#x} {old:02x}->{new:02x}: {exc}')
        else:
            raise ValueError('corruption accepted')
        finally:
            stream.seek(pos)
            stream.write(bytes([old]))


if __name__ == '__main__':
    main()
