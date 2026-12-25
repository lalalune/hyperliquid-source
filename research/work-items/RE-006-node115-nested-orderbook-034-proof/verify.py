"""Static #115 insert -> slab grow -> allocation result binding."""
import hashlib
import platform
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# ELF VA, exclusive end, .eh_frame record (pcrel sdata4).
FRAMES = [(0x5911890, 0x5911b27, 0x138a8ec),
          (0x5911b30, 0x5911dc7, 0x138a980),
          (0x58df360, 0x58df78b, 0x13895bc),
          (0x58df790, 0x58dfbbb, 0x1389610),
          (0x43bbd40, 0x43bbda4, 0xea47c8),
          (0x43bd550, 0x43bd639, 0xea513c)]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(data, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = {}
    for i in md.disasm(bytes(data), start):
        op = (i.mnemonic + ' ' + i.op_str).strip()
        if i.mnemonic == 'call' and i.op_str.startswith('qword ptr [rip'):
            op = f'call [{i.address + i.size + i.disp:#x}]'
        rows[i.address] = op
    check(rows and i.address + i.size == start + len(data), 'incomplete decode')
    return rows


def expect(rows, start, end, spec):
    actual = [(a, op) for a, op in rows.items() if start <= a < end]
    wanted = [s.strip() for s in spec.split(';')]
    check(len(actual) == len(wanted) and actual[0][0] == start, f'extent {start:#x}')
    for (a, op), want in zip(actual, wanted):
        check(op == want, f'{a:#x} got {op} expected {want}')


def analyze(bodies):
    for delta, slot in [(0, 0x64e5a30), (0x430, 0x64e5a38)]:
        start = 0x58df360 + delta
        rows = decode(bodies[start], start)
        check(0x58df60f + delta in rows and 0x58df58d + delta in rows, 'branch targets')
        expect(rows, 0x58df53b + delta, 0x58df5b2 + delta, f"""
            mov r13, qword ptr [r14 + 0x20]; mov qword ptr [rsp + 0x38], r13;
            mov rbp, qword ptr [r14 + 0x10]; mov rax, qword ptr [r14 + 0x18];
            inc rax; mov rcx, 0xffffffffffffffff; cmovne rcx, rax;
            mov qword ptr [r14 + 0x18], rcx; cmp r13, rbp; jne {0x58df60f + delta:#x};
            lea rdi, [rsp + 0x40]; mov edx, 0x110; mov rsi, r15; call [0x64df508];
            cmp r13, qword ptr [r14]; jne {0x58df58d + delta:#x};
            lea r12, [rsp + 0x60]; mov rdi, r14; call [{slot:#x}];
            imul rdi, r13, 0x110; add rdi, qword ptr [r14 + 8];
            mov edx, 0x110; mov rsi, r15; call [0x64df508]; lea rbp, [r13 + 1];
            mov qword ptr [r14 + 0x10], rbp; mov qword ptr [r14 + 0x20], rbp""")

    grow = decode(bodies[0x43bbd40], 0x43bbd40)
    expect(grow, 0x43bbd40, 0x43bbda4, """
        push r14; push rbx; sub rsp, 0x18; mov rbx, rdi; mov rsi, qword ptr [rdi];
        lea rax, [rsi + rsi]; cmp rax, 5; mov r14d, 4; cmovae r14, rax;
        mov rdx, qword ptr [rdi + 8]; mov rdi, rsp; mov r8d, 8; mov r9d, 0x110;
        mov rcx, r14; call 0x43bd550; cmp dword ptr [rsp], 1; je 0x43bbd94;
        mov rax, qword ptr [rsp + 8]; mov qword ptr [rbx + 8], rax;
        mov qword ptr [rbx], r14; add rsp, 0x18; pop rbx; pop r14; ret;
        mov rdi, qword ptr [rsp + 8]; mov rsi, qword ptr [rsp + 0x10]; call [0x64df498]""")
    alloc = decode(bodies[0x43bd550], 0x43bd550)
    expect(alloc, 0x43bd550, 0x43bd5ad, """
        push r15; push r14; push r12; push rbx; push rax; mov rax, r9; mov r15, r8;
        mov r8, rdx; mov rbx, rdi; mul rcx; mov r14, rax; seto al;
        movabs rcx, 0x8000000000000000; sub rcx, r15; cmp r14, rcx; seta cl;
        or cl, al; mov r12d, 1; je 0x43bd597; mov eax, 8; xor r14d, r14d;
        jmp 0x43bd626; test rsi, rsi; je 0x43bd5d3; cmp r15, 0x11; setb al;
        cmp r15, r14; setbe cl; test al, cl; jne 0x43bd5c5""")
    expect(alloc, 0x43bd5c5, 0x43bd5e9, """
        mov rdi, r8; mov rsi, r14; call [0x64df588]; jmp 0x43bd607;
        test r14, r14; je 0x43bd617; cmp r15, 0x11; setb al;
        cmp r15, r14; setbe cl; test al, cl; jne 0x43bd5fe""")
    expect(alloc, 0x43bd5fe, 0x43bd639, """
        mov rdi, r14; call [0x64df480]; test rax, rax; jne 0x43bd61a;
        mov qword ptr [rbx + 8], r15; mov eax, 0x10; jmp 0x43bd626; mov rax, r15;
        mov qword ptr [rbx + 8], rax; mov eax, 0x10; xor r12d, r12d;
        mov qword ptr [rbx + rax], r14; mov qword ptr [rbx], r12;
        add rsp, 8; pop rbx; pop r12; pop r14; pop r15; ret""")
    return grow


def main():
    print('RE-006 #3915 node115', platform.python_version(), cs.__version__, elftools.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        check(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        print('sha256', SHA)
        elf = ELFFile(f)
        def read(section, va, size):
            s = elf.get_section_by_name(section)
            offset = va - s['sh_addr']
            check(0 <= offset <= s['sh_size'] - size, section)
            f.seek(s['sh_offset'] + offset)
            return f.read(size)
        bodies = {}
        for start, end, record in FRAMES:
            size, cie, disp, span = struct.unpack('<IIiI', read('.eh_frame', record, 16))
            check(size >= 12 and cie and record + 8 + disp == start and start + span == end, 'FDE')
            bodies[start] = read('.text', start, span)
            print(f'FDE {record:#x} [{start:#x},{end:#x})', hashlib.sha256(bodies[start]).hexdigest())
        rel = elf.get_section_by_name('.rela.dyn')
        slots = [0x64e5a30, 0x64e5a38]
        refs = [(a, t, v) for a, t, v in struct.iter_unpack('<QQq', rel.data()) if a in slots]
        check(sorted(refs) == [(a, 8, 0x43bbd40) for a in slots], 'relative relocations')
        for a, _, v in refs:
            print(f'RELATIVE {a:#x} -> {v:#x}')
    for ring, insert, sites in [(0x5911890, 0x58df360, [0x59119d1, 0x5911a3f]),
                                (0x5911b30, 0x58df790, [0x5911c71, 0x5911cdf])]:
        rows = decode(bodies[ring], ring)
        calls = [a for a, op in rows.items() if op == f'call {insert:#x}']
        check(calls == sites, 'ring caller')
        print(f'{ring:#x} calls {insert:#x} at', *map(hex, calls))
    for a, op in analyze(bodies).items():
        print(f'{a:x} {op}')
    for owner, va in [(0x58df790, 0x58df9c7), (0x43bbd40, 0x43bbd6e),
                      (0x43bbd40, 0x43bbd7e), (0x43bd550, 0x43bd57e)]:
        changed = bytearray(bodies[owner])
        changed[va - owner] ^= 1
        try:
            analyze({**bodies, owner: changed})
        except ValueError as e:
            print(f'rejected bit flip {va:#x}', e)
        else:
            raise ValueError(f'accepted corruption {va:#x}')
    print('PASS 2 append paths, shared growth, allocation exits, 4 controls')


if __name__ == '__main__':
    main()
