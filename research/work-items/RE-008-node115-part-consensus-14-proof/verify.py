"""Run from checkout root. Only the independent Rust tests execute."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

pin = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
target = Path('artifacts/node/115/hl-node')
with target.open('rb') as stream:
    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != pin:
        raise ValueError('wrong target')
    print(digest, 'capstone', capstone.__version__, flush=True)
    elf = ELFFile(stream)
    text = elf.get_section_by_name('.text')
    frame = elf.get_section_by_name('.eh_frame')
    windows = {}
    for fde, start, end in [(0x117caa8, 0x2af7150, 0x2af77ee),
                            (0x1198d5c, 0x2cedc50, 0x2ceddf8),
                            (0x11946e4, 0x2ca03a0, 0x2ca0751)]:
        stream.seek(frame['sh_offset'] + fde - frame['sh_addr'])
        size, cie, rel, length = struct.unpack('<IIiI', stream.read(16))
        if (fde+4-cie, fde+8+rel, length) != (0x103d604, start, end-start):
            raise ValueError('FDE')
        stream.seek(text['sh_offset'] + start - text['sh_addr'])
        windows[start] = stream.read(length)
        print(f'FDE {fde:x} [{start:x},{end:x})', hashlib.sha256(windows[start]).hexdigest())

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def check(data, verbose=False):
    ins = {}
    for addr, raw in data.items():
        block = list(md.disasm(raw, addr))
        if sum(i.size for i in block) != len(raw):
            raise ValueError('decode')
        ins.update((i.address, i) for i in block)
    # Walk both successors of conditional branches. Calls return normally.
    todo = [0x2ca03a0]
    seen = set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        if pc not in ins or not 0x2ca03a0 <= pc < 0x2ca0652:
            raise ValueError('CFG escape')
        seen.add(pc)
        i = ins[pc]
        if i.group(capstone.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret'):
            todo.append(pc+i.size)
    if {p for p in seen if ins[p].mnemonic == 'ret'} != {0x2ca0651}:
        raise ValueError('exit')
    if verbose:
        print('cleanup reachable instructions', len(seen))
    for line in facts.splitlines():
        address, expected = line.split(' ', 1)
        pc = int(address, 16)
        i = ins[pc]
        if pc >= 0x2ca03a0 and pc < 0x2ca0652 and pc not in seen:
            raise ValueError('unreachable')
        actual = (i.mnemonic + ' ' + i.op_str).strip()
        if expected.startswith('slot '):
            if i.mnemonic != 'call' or i.operands[0].mem.base != capstone.x86.X86_REG_RIP:
                raise ValueError('indirect call')
            actual = f'slot {pc+i.size+i.disp:x}'
        if actual != expected:
            raise ValueError(f'{pc:x} {actual} expected {expected}')
        if verbose:
            print(address, i.bytes.hex(), actual if not expected.startswith("slot ") else i.mnemonic + " " + i.op_str)


facts = """2af76e6 call 0x2cedc50
2cedc61 mov r14, qword ptr [rdi + 8]
2cedc65 lock inc qword ptr [r14 + 0x10]
2cedc6a mov r12, qword ptr [rsi]
2cedc90 test al, 1
2cedc92 jne 0x2cedd73
2cedd8e mov rax, r12
2cedd91 neg rax
2cedd94 jno 0x2cedd9a
2cedd96 mov al, 5
2cedd98 jmp 0x2ceddc8
2cedda7 mov edx, 0xa8
2ceddb2 mov qword ptr [rsp + 8], r12
2ceddb7 lea rdi, [rsp + 8]
2ceddbc call 0x2ca03a0
2ceddc1 lock dec qword ptr [r14 + 0x10]
2ceddc6 xor eax, eax
2ceddd6 ret
2ca03b3 mov rax, qword ptr [rdi + 0x10]
2ca03bf je 0x2ca0485
2ca03ca mov rbx, qword ptr [rax + 8]
2ca03f3 shl rax, 5
2ca03f7 mov rcx, qword ptr [rbx + rax + 8]
2ca0466 call 0x2447f90
2ca0471 jne 0x2ca0460
2ca047f jne 0x2ca03f0
2ca048a mov rsi, qword ptr [rbx]
2ca0490 je 0x2ca04a2
2ca0492 mov rdi, qword ptr [rbx + 8]
2ca0496 shl rsi, 5
2ca049a xor edx, edx
2ca049c slot 64df4a0
2ca04a2 mov rdi, qword ptr [rbx + 0x20]
2ca04a6 mov rbx, qword ptr [rbx + 0x28]
2ca04aa add rdi, 8
2ca04ae inc rbx
2ca04c0 cmp rbx, 1
2ca04c4 je 0x2ca04d7
2ca04c6 lea r15, [rdi + 0x40]
2ca04ca dec rbx
2ca04cd call 0x2310be0
2ca04d5 jmp 0x2ca04c0
2ca04dc mov rsi, qword ptr [rbx + 0x18]
2ca04e3 je 0x2ca04f5
2ca04e5 mov rdi, qword ptr [rbx + 0x20]
2ca04e9 shl rsi, 6
2ca04ed xor edx, edx
2ca04ef slot 64df4a0
2ca04f5 mov rcx, qword ptr [rbx + 0x98]
2ca04ff je 0x2ca053c
2ca0501 mov rdx, qword ptr [rbx + 0xa0]
2ca0508 mov rax, qword ptr [rbx + 0xa8]
2ca0566 call 0x2447f90
2ca0571 jne 0x2ca0560
2ca0578 mov rsi, qword ptr [rax + 0x30]
2ca057c mov rax, rsi
2ca057f neg rax
2ca0582 jo 0x2ca05af
2ca0584 movabs rax, 0x8000000000000001
2ca058e cmp rsi, rax
2ca0591 je 0x2ca05bd
2ca0593 test rsi, rsi
2ca0596 je 0x2ca05bd
2ca059d mov rdi, qword ptr [rax + 0x38]
2ca05a1 shl rsi, 5
2ca05a5 xor edx, edx
2ca05a7 slot 64df4a0
2ca05ad jmp 0x2ca05bd
2ca05b4 lea rdi, [rax + 0x38]
2ca05b8 call 0x2474870
2ca05c2 lea rdi, [rbx + 0x50]
2ca05c6 call 0x24726c0
2ca05cb mov rcx, qword ptr [rbx + 0x68]
2ca05d2 je 0x2ca0609
2ca05d4 mov rdx, qword ptr [rbx + 0x70]
2ca05d8 mov rax, qword ptr [rbx + 0x78]
2ca0636 call 0x2447f90
2ca0641 jne 0x2ca0630
2ca0651 ret"""
check(windows, True)
for pc, offset in [(0x2ca0582, 0), (0x2ca0584, 2), (0x2ca04e9, 3), (0x2ceddc1, 4)]:
    base = max(start for start in windows if start <= pc)
    altered = bytearray(windows[base])
    altered[pc-base+offset] ^= 1
    try:
        check({**windows, base: bytes(altered)})
    except ValueError as err:
        if not str(err).startswith(f'{pc:x} '):
            raise
        print('rejected', err)
    else:
        raise ValueError('accepted corruption')

for profile in [[], ['--release']]:
    subprocess.run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '-j2',
                    '--target-dir', 'work/c14-build', '--manifest-path',
                    'src/node115-execution-publication/Cargo.toml', *profile], check=True)
print("RE-008 complete offline replay")
