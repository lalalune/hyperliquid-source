"""Offline RE-007 #3920 deployer caller proof. MIT."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = HERE.parents[2] / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SLOT = 0x64e7c58
CHECK = 0x446b170
FIRST = 0x55aa140
CASES = [(FIRST, 0x7c0, 0x55cf5d0), (0x55ab210, 0x1330, 0x55cfa30)]


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def body(elf, start, size, fde):
    eh = elf.get_section_by_name('.eh_frame')
    pos = fde - eh['sh_addr']
    data = eh.data()
    length, back, delta, span = unpack_from('<IIiI', data, pos)
    cie = pos + 4 - back
    # Both observed CIE forms specify DW_EH_PE_pcrel | sdata4.
    require(0 <= cie < pos and pos + length + 4 <= len(data) and length >= 12,
            'unwind bounds')
    require(data[cie+4:cie+17] == bytes.fromhex('00000000017a5200017810011b')
            or (data[cie+4:cie+19] == bytes.fromhex('00000000017a504c5200017810079b')
                and data[cie+23:cie+25] == b'\x1b\x1b'), 'CIE format')
    require((fde + 8 + delta, span) == (start, size), 'FDE extent')
    section = elf.get_section_by_name('.text')
    off = start - section['sh_addr']
    require(0 <= off <= section['sh_size'] - size, 'text bounds')
    elf.stream.seek(section['sh_offset'] + off)
    raw = elf.stream.read(size)
    print(f'FDE {fde:#x} [{start:#x},{start+size:#x}) {span}B sha256={sha256(raw).hexdigest()}')
    return raw


def decode(raw, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a: (a+n, f'{m} {o}'.strip()) for a, n, m, o in md.disasm_lite(raw, base)}
    require(ins[max(ins)][0] == base + len(raw), 'decode extent')
    return ins


def reachable(ins, base):
    pending = [base]
    seen = set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        nxt, op = ins[pc]
        if op.startswith('j') and ' 0x' in op:
            dest = int(op.split()[1], 16)
            if dest in ins:
                pending.append(dest)
        if not op.startswith(('jmp ', 'ret', 'ud2')) and nxt in ins:
            pending.append(nxt)
    return seen


def caller(raw, base, field, follow):
    ins = decode(raw, base)
    shift = base - FIRST
    live = reachable(ins, base)

    def block(begin, end, expected):
        pc = begin + shift
        for op in expected.strip().splitlines():
            require(pc in live, f'unreachable {pc:#x}')
            nxt, actual = ins[pc]
            require(actual == op, f'{pc:#x} expected {op}, got {actual}')
            pc = nxt
        require(pc == end + shift, 'block end')

    reject = 0x55aaa7a + shift
    gate = 0x55aa861 + shift
    call = 0x55aa86d + shift
    require(raw[call-base:call-base+2] == b'\xff\x15', 'indirect call')
    disp, = unpack_from('<i', raw, call-base+2)
    require(call+6+disp == SLOT, 'GOT destination')
    block(0x55aa5ef, 0x55aa612, f"""
movzx eax, byte ptr [rax + 0x3c]
cmp al, 4
jne {0x55aa843+shift:#x}
cmp byte ptr [rbp + 0x7b8], 0
mov rdx, qword ptr [rsp + 0x10]
je {0x55aa855+shift:#x}
jmp {gate:#x}""")
    block(0x55aa843, 0x55aa935, f"""
cmp byte ptr [rbp + 0x7b9], 0
mov rdx, qword ptr [rsp + 0x10]
jne {gate:#x}
cmp al, 2
jb {gate:#x}
mov word ptr [r12], 0x180
jmp {reject:#x}
lea rsi, [rbp + {field:#x}]
lea rdi, [rsp + 0x30]
call qword ptr [rip + {disp:#x}]
cmp word ptr [rsp + 0x30], 0x1a2
jne {0x55aa935+shift:#x}
pxor xmm0, xmm0
movdqa xmmword ptr [rsp + 0x30], xmm0
mov dword ptr [rsp + 0x40], 0
mov rax, qword ptr [rsp + 0x10]
movdqu xmm1, xmmword ptr [rax]
movd xmm2, dword ptr [rax + 0x10]
pcmpeqb xmm2, xmm0
pcmpeqb xmm1, xmm0
pand xmm1, xmm2
pmovmskb eax, xmm1
cmp eax, 0xffff
je {0x55aa8fa+shift:#x}
mov rax, qword ptr [rsp + 0x10]
movdqu xmm0, xmmword ptr [rax]
movdqa xmmword ptr [rsp + 0x140], xmm0
mov eax, dword ptr [rax + 0x10]
mov dword ptr [rsp + 0x150], eax
lea rdi, [rsp + 0x30]
lea rdx, [rsp + 0x140]
mov rsi, rbp
xor ecx, ecx
call {follow:#x}
movzx eax, word ptr [rsp + 0x30]
cmp eax, 0x1a2
jne {0x55aaa1a+shift:#x}
movdqa xmm0, xmmword ptr [rsp + 0xc0]
movdqa xmm1, xmmword ptr [rsp + 0xd0]
movdqa xmmword ptr [rsp + 0x1b0], xmm0
movdqa xmmword ptr [rsp + 0x1c0], xmm1
mov rax, qword ptr [rsp + 0xe0]
mov qword ptr [rsp + 0x1d0], rax
xor ebx, ebx
jmp {0x55aaab8+shift:#x}""")
    # Track all seven 16-byte lanes through the non-success edge.
    copies = []
    for offset in (96, 80, 64):
        copies.extend([f'movaps xmm0, xmmword ptr [rsp + {48+offset:#x}]',
                       f'movaps xmmword ptr [r12 + {offset:#x}], xmm0'])
    for i in range(4):
        copies.append(f'movdqa xmm{i}, xmmword ptr [rsp + {48+16*i:#x}]')
    for i in reversed(range(4)):
        dest = f'r12 + {16*i:#x}' if i else 'r12'
        copies.append(f'movdqa xmmword ptr [{dest}], xmm{i}')
    copies.append(f'jmp {reject:#x}')
    block(0x55aa935, 0x55aa994, '\n'.join(copies))
    for dest in (reject, 0x55aaa1a+shift, 0x55aaab8+shift):
        require(dest in live, 'exit boundary')
    print(f'{call:#x} {raw[call-base:call-base+6].hex()} registry=rbp+{field:#x} '
          f'failure={0x55aa935+shift:#x} copy=112B zero={0x55aa8fa+shift:#x} nonzero={follow:#x}')


def main():
    print('RE-007 #3920 python', sys.version.split()[0], 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    with NODE.open('rb') as stream:
        digest = sha256(stream.read()).hexdigest()
        require(digest == SHA, 'node digest')
        print('Linux x86-64 #115', digest)
        elf = ELFFile(stream)
        rel = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] == SLOT]
        require(len(rel) == 1 and rel[0]['r_info'] == 8 and rel[0]['r_addend'] == CHECK,
                'relative relocation')
        print(f'{SLOT:#x} R_X86_64_RELATIVE -> {CHECK:#x}')
        child = decode(body(elf, CHECK, 373, 0xebc0c8), CHECK)
        for pc, op in [(0x446b175, 'mov rcx, qword ptr [rsi + 0x10]'),
                       (0x446b1df, 'mov r11d, dword ptr [rdx + 0x10]'),
                       (0x446b1e7, 'movups xmm0, xmmword ptr [rdx]'),
                       (0x446b259, 'mov word ptr [rbx], 0xf0'),
                       (0x446b27b, 'mov word ptr [rdi], 0x1a2')]:
            require(child[pc][1] == op, 'child ABI')
        for i, case in enumerate(CASES):
            raw = body(elf, case[0], 4302, 0x135bf48 + i*0x54)
            body(elf, case[2], 1115, 0x135dad8 + i*0x54)
            caller(raw, *case)
            for pc, reason in [(0x55aa864, 'registry displacement'),
                               (0x55aa86f, 'slot displacement'),
                               (0x55aa8b5, 'zero branch polarity')]:
                bad = bytearray(raw)
                bad[pc-FIRST] ^= 1
                try:
                    caller(bad, *case)
                except ValueError as err:
                    print(f'REJECT {reason}: {err}')
                else:
                    raise ValueError('accepted corrupt caller')
    print('PASS 2 caller slices, 6 corruptions rejected')


if __name__ == '__main__':
    main()
