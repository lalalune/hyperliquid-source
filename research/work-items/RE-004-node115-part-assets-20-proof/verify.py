"""Offline RE-004 #3908. Read original ELF virtual addresses only."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY = 0x4483500
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def decode(data, start):
    code = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in code.values()) == len(data), 'partial decode')
    return code


def rip(i):
    check(i.operands[-1].mem.base == capstone.x86.X86_REG_RIP, 'RIP base')
    return i.address + i.size + i.disp


def sequence(code, pc, expected):
    check(bool(expected), 'empty expected sequence')
    for op in expected.split('|'):
        check(pc in code, f'{pc:#x} not decoded')
        i = code[pc]
        actual = (i.mnemonic + ' ' + i.op_str).rstrip()
        check(actual == op, f'{pc:#x} expected {op}, got {actual}')
        pc += i.size
    return pc


def verify_tail(data):
    c = decode(data, ENTRY)
    for i in c.values():
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].imm in c, 'invalid local edge')
    sequence(c, 0x4483632, 'js 0x44837d2')
    sequence(c, 0x4483692, 'mov qword ptr [rbp + 0x28], r14')
    sequence(c, 0x4483710, 'js 0x448380b')
    sequence(c, 0x448374a,
             'mov rax, r12|shr rax, 0x20|je 0x4483791|mov rax, r12|xor edx, edx|div r9|'
             'mov r15, qword ptr [rbx + 0x48]|mov r14, r15|add r14, rax|jb 0x44837a5|'
             'sub r14, r8|jae 0x448377e')
    sequence(c, 0x4483791,
             'mov eax, r12d|xor edx, edx|div r9d|mov r15, qword ptr [rbx + 0x48]|'
             'mov r14, r15|add r14, rax|jae 0x4483767')
    sequence(c, 0x4483773, 'xor r14d, r14d|xor edi, edi')
    sequence(c, 0x448377e, 'mov qword ptr [rbx + 0x48], r14')
    sequence(c, 0x44837ac, 'xor edi, edi|mov r14, rax|mov r12, r8')
    sequence(c, 0x44837ba,
             'mov r8, r12|add r15, r14|mov r14, 0xffffffffffffffff|cmovae r14, r15|'
             'sub r14, r8|jb 0x448376c|jmp 0x448377e')
    sequence(c, 0x44837ff, 'mov rcx, 0xffffffffffffffff|jmp 0x448363b')
    sequence(c, 0x448383e, 'mov rcx, 0xffffffffffffffff|jmp 0x4483719')
    for lea, call, loc in [(0x448376c, 0x4483778, 0x648ba68),
                           (0x44837a5, 0x44837b4, 0x648ba68),
                           (0x44837d2, 0x44837e5, 0x648bb70),
                           (0x448380b, 0x4483821, 0x648bb70)]:
        check(c[lea].mnemonic == 'lea' and c[lea].op_str.startswith('rsi, ')
              and rip(c[lea]) == loc, 'location')
        check(c[call].mnemonic == 'call' and rip(c[call]) == 0x64e4ea8, 'reporter')
    return c


def inspect(elf):
    def read(va, length):
        elf.stream.seek(next(elf.address_offsets(va, length)))
        return elf.stream.read(length)

    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)

    def body(record, va, size):
        f = frames._parse_entry_at(record - s.address).header
        check((f.initial_location, f.address_range) == (va, size), 'FDE')
        print(f'FDE {record:#x} [{va:#x},{va+size:#x}) {size} bytes')
        return read(va, size)

    caller = decode(body(0xe89238, 0x4206f70, 404), 0x4206f70)
    sequence(caller, 0x420705b, 'mov rdx, r14|mov rcx, rbx|call 0x4483500')
    data = body(0xebc8f8, ENTRY, 864)
    c = verify_tail(data)
    rel = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if t == 8}
    check(rel[0x64e4ea8] == 0x4524e40, 'reporter relocation')
    for loc, name, line in [(0x648ba68, b'l1/src/qtys/impl_ntl.rs', 26),
                            (0x648bb70, b'l1/src/qtys/impl_sz.rs', 9)]:
        size, n, col = struct.unpack('<QII', read(loc + 8, 16))
        check((size, n, col) == (len(name), line, 1) and read(rel[loc], size) == name, 'metadata')
        print(f'{loc:#x} -> {rel[loc]:#x} {name.decode()}:{n}:{col}')
    helper = decode(body(0x12aa518, 0x4524e40, 369), 0x4524e40)
    sequence(helper, 0x4524e7e, 'movups xmm0, xmmword ptr [rsi]|mov eax, dword ptr [rsi + 0x10]')
    sequence(helper, 0x4524eb7, 'jne 0x4524f66|add rsp, 0x38|pop rbx|pop r14|ret')
    print('0x64e4ea8 -> 0x4524e40; notification instructions', len(c))
    for i in [caller[0x4207061], c[0x4483692], *[x for a, x in c.items()
              if 0x4483758 <= a < 0x4483782 or 0x4483791 <= a < 0x44837d2
              or a in (0x44837e5, 0x4483806, 0x4483821, 0x4483845)], helper[0x4524ec4]]:
        print(f'{i.address:x} {i.bytes.hex():16} {i.mnemonic} {i.op_str}'.rstrip())
    for addr in (0x44837c7, 0x44837a3):
        bad = bytearray(data)
        bad[addr - ENTRY + (2 if addr == 0x44837c7 else 0)] ^= 1
        try:
            verify_tail(bytes(bad))
        except ValueError as err:
            check(str(err).startswith(hex(addr)), 'wrong rejection')
            print('rejected', err)
        else:
            raise ValueError('accepted inverted carry')


if __name__ == '__main__':
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        check(hashlib.sha256(stream.read()).hexdigest() == PIN, 'digest')
        print('RE-004 #115', PIN, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
        inspect(ELFFile(stream))
    for profile in [[], ['--release']]:
        cmd = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '-j2', *profile,
               '--manifest-path', 'src/node115-quantity-notification/Cargo.toml',
               '--lib', '--', '--test-threads=1']
        print(' '.join(cmd), flush=True)
        subprocess.run(cmd, cwd=ROOT, check=True)
