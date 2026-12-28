"""#3912. Follow the ww setter through price refresh in all three node #115 layouts."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'RE-010-i3912-token-flags-115'))
from paths import EXECUTORS, PATHS, SHA, close, decode, paths, require, rip, sequence

REFRESH = (0x2bec9d0, 0x54c5f30, 0x54c64a0)


def check_setter(node, code, start, refresh):
    def seq(offset, *ops):
        sequence(code, start + offset, *ops)

    seq(0x138, 'test rax, rax', f'je {start+0x1f1:#x}', 'cmp byte ptr [rdx], 1',
        f'jne {start+0xe0:#x}', 'mov rax, qword ptr [rax]', 'cmp rax, qword ptr [r15 + 0xb8]',
        f'jae {start+0x231:#x}', 'mov rcx, qword ptr [r15 + 0xb0]', 'imul rdx, rax, 0x158',
        'mov rax, qword ptr [rcx + rdx + 0x58]', 'mov rcx, qword ptr [rcx + rdx + 0x60]',
        'mov rdx, qword ptr [r15 + 0x98]', 'mov rsi, qword ptr [r15 + 0xa0]', 'shl rcx, 3')
    seq(0x190, 'cmp rcx, r8', f'je {start+0x1be:#x}', 'mov rdi, qword ptr [rax + r8]',
        'cmp rdi, rsi', f'jae {start+0x240:#x}', 'shl rdi, 5', 'add r8, 8',
        'cmp qword ptr [rdx + rdi + 8], 0', f'jne {start+0x190:#x}', f'jmp {start+0xe0:#x}')
    seq(0x1be, 'mov word ptr [r14], 0xfa')
    seq(0x201, 'lea rsi, [r15 + 0x3b8]', 'mov rdi, rsp')
    require(node.dynamic[rip(code[start+0x20b])] == (8, 0x44da4f0), 'merge')
    seq(0x211, 'mov rdi, r15', f'call {refresh:#x}', 'mov word ptr [r14], 0x1a2')


def check_refresh(node, code, start):
    # First layout includes the extra-token set search before the insert.
    full = start == REFRESH[0]
    shift = 0xb70 if start == REFRESH[2] else 0

    def seq(offset, *ops):
        sequence(code, start + offset, *ops)

    seq(0x14, 'cmp dword ptr [rdi + 0x80], 1', f'jne {start+(0xc5 if full else 0x30):#x}')
    if full:
        seq(0x21, 'mov rax, qword ptr [rbx + 0x88]', 'mov rcx, qword ptr [rbx + 0x3b8]')
        seq(0x75, f'je {start+0xc5:#x}')
        seq(0x92, 'lea rdx, [rbx + 0x3b8]', 'mov qword ptr [rsp], rdx', 'mov qword ptr [rsp + 8], rax')
        seq(0xc0, 'call 0x26db6f0')
    else:
        seq(0x1d, 'mov rsi, qword ptr [rbx + 0x88]', 'lea rdi, [rbx + 0x3b8]', 'call 0x51d4a80')
    seq(0xc5 if full else 0x30, 'mov rax, qword ptr [rbx + 0x378]')
    seq(0x199 if full else 0x107, 'call 0x3d71740')
    seq(0x1bd if full else 0x12a, 'mov rsi, qword ptr [rbx + 0x3b8]')
    seq(0x1ef if full else 0x15f, 'lea r15, [rbx + 0x90]')
    seq(0x285 if full else 0x1f9, 'lea r13, [rbx + 0x318]')
    one = 0x2a0 if full else 0x210
    seq(one, 'mov r14d, 1', 'mov rdi, r13', 'mov rsi, r12', 'mov rdx, r14',
        'call 0x2dc5890' if full else 'call 0x4dd4180')
    price = 0x306 if full else 0x279
    seq(price-0x19, 'mov r12, qword ptr [rax]', 'test r12, r12', f'je {start+one:#x}',
        'lea rdi, [rbx + 0x80]', 'mov rsi, r12', f'lea rdx, [rbx + {0x3ad8+shift:#x}]')
    require(node.dynamic[rip(code[start+price])] == (8, 0x3bf61d0), 'price selector')
    seq(price+6, 'mov r14, rax', 'test rax, rax', f'je {start+one+20:#x}')
    seq(price+0x2e, 'movzx eax, byte ptr [rcx + 0x49]', 'imul rdx, r12, 0x158',
        'sub al, byte ptr [rcx + rdx + 0x48]')
    seq(price+0x43, f'cmp byte ptr [rbx + {0xb9a+shift:#x}], 3')
    loop = 0x520 if full else 0x490
    seq(loop-0x2c if full else loop-0x2d, f'mov rax, qword ptr [rbx + {0x7d0+shift:#x}]')
    seq(loop-0x20 if full else loop-0x21, f'mov rbx, qword ptr [rbx + {0x7c8+shift:#x}]',
        'imul r14, rax, 0x510', 'xor r12d, r12d')
    slot = rip(code[start + (0x511 if full else 0x480)])
    require(node.dynamic[slot] == (8, 0x3c49220), 'collateral scaling')
    seq(loop, 'mov rsi, qword ptr [rbx + r12 + 0x58]', 'mov edx, 0x3b9aca00', 'mov rdi, r15', 'call r13')
    divisor = rip(code[start+loop+0x39])
    require(node.body(divisor, divisor+8) == struct.pack('<d', 1e9), 'scale divisor')
    seq(loop+0x41, 'movsd qword ptr [rbx + r12 + 0x4e0], xmm1', 'add r12, 0x510',
        'cmp r14, r12', f'jne {start+loop:#x}')


def verify(node, start, size, check, offsets, *args):
    code = decode(node, start, start+size)
    check(node, code, start, *args)
    for offset in offsets:
        ip = start + offset
        raw = bytearray(code[ip].bytes)
        raw[-1] ^= 1
        changed, = node.md.disasm(bytes(raw), ip)
        try:
            check(node, {**code, ip: changed}, start, *args)
        except ValueError:
            continue
        raise AssertionError(f'accepted mutation at {ip:#x}')
    print(hex(start), size, hashlib.sha256(node.body(start, start+size)).hexdigest(), 'rejected', len(offsets))


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, '#115')
    print('Linux x86-64 node #115', SHA)
    for executor, chain, refresh in zip(EXECUTORS, PATHS, REFRESH, strict=True):
        paths(node, executor, chain)
        verify(node, chain[-1], 618, check_setter,
               (0x141, 0x15d, 0x169, 0x193, 0x1a2, 0x1aa, 0x1be, 0x201, 0x214, 0x219), refresh)
        full = refresh == REFRESH[0]
        verify(node, refresh, 1528 if full else 1383, check_refresh,
               (0x14, 0x199, 0x285, 0x2a0, 0x312, 0x33f, 0x525, 0x561) if full else
               (0x14, 0x107, 0x1f9, 0x210, 0x285, 0x2b2, 0x495, 0x4d1))
    ins = decode(node, 0x3bf61d0, 0x3bf6514)
    sequence(ins, 0x3bf63ed, 'cmp qword ptr [rcx + r12 + 8], 0', 'jne 0x3bf63d0')
    for ip in (0x3bf6406, 0x3bf6471):
        require(node.dynamic[rip(ins[ip])] == (8, 0x3c11570), 'book reference')
    sequence(ins, 0x3bf6481, 'call rbp', 'mov r13, rax', 'mov rdi, r15', 'mov rsi, rbx',
             'mov rdx, r12', 'call rbp')
    sequence(ins, 0x3bf64ab, 'jmp 0x3c201e0')
    print('3 ww paths, 54 setter/refresh mutations rejected, direct and two-leg pricing edges')


if __name__ == '__main__':
    main()
