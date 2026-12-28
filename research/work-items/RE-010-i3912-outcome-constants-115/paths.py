"""#3912. Check all three #115 UU consumers against the writer's field order."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-periods-115'))
from trace import EXECUTORS, SHA, branch, close, decode, require, sequence


def writer(node):
    ins = {r.address: r for r in node.md.disasm(node.body(0x28ee890, 0x28eea5f), 0x28ee890)}

    def literal(at, text):
        r = ins[at]
        require(r.mnemonic == 'lea' and 'rip ' in r.op_str, 'name reference')
        ptr = at + r.size + r.disp
        require(node.body(ptr, ptr + len(text)) == text.encode(), text)

    literal(0x28ee8a1, 'UU')
    sequence(ins, 0x28ee8b3, 'mov r8d, 0x5a')
    for i, key in enumerate(('mti', 'mdo', 'mdod', 'mnd', 'mao', 'mnao', 'mnaq')):
        at = 0x28ee92d + 0x27*i
        literal(at, key)
        if i:
            sequence(ins, at-4, f'lea r8, [r14 + {8+16*i:#x}]')
        else:
            sequence(ins, 0x28ee8d7, 'lea r8, [r14 + 8]')
        sequence(ins, at+20, 'call 0x25c8770')
    sequence(ins, 0x28eea3a, 'add r14, 0x78')
    literal(0x28eea3e, 'den')
    sequence(ins, 0x28eea52, 'mov r8, r14', 'call 0x25c4d30')


def check(ins, start, owner, success):
    tags = (None, 'rbp', 'r13', 'r14', 'r11', 'r9', 'rdi')
    values = ('r15', 'r12', 'rbx', 'r10', 'r8', 'rsi', 'rdx')
    at = sequence(ins, start, f'mov rcx, {owner}', 'movabs rax, 0xccccccccccccccc')
    for i in range(1, 7):
        at = sequence(ins, at, f'mov {tags[i]}, qword ptr [r15 + {8+16*i:#x}]',
                      f'mov {values[i]}, qword ptr [r15 + {16+16*i:#x}]')
    at = sequence(ins, at, 'mov qword ptr [rsp + 0x200], rdx', 'movzx edx, byte ptr [r15 + 0x78]',
                  'mov byte ptr [rsp + 0x18], dl')
    controls = []
    for i, (tag, value) in enumerate(zip(tags, values, strict=True)):
        at = sequence(ins, at, f'test {tag}, {tag}' if tag else 'cmp byte ptr [r15 + 8], 0')
        if i == 2:
            at = sequence(ins, at, 'mov r15, rcx')
        at, skip = branch(ins, at, 'je')
        if i == 0:
            at = sequence(ins, at, 'mov r15, qword ptr [r15 + 0x10]')
        if i == 6:
            at = sequence(ins, at, 'mov rdx, qword ptr [rsp + 0x200]')
        at = sequence(ins, at, f'cmp {value}, rax')
        if i == 6:
            at = sequence(ins, at, 'mov rax, rdx')
            value = 'rax'
        store, failure = branch(ins, at, 'jae')
        base = 'rcx' if i < 2 else 'r15'
        at = sequence(ins, store, f'mov qword ptr [{base} + {0x258+8*i:#x}], {value}')
        require(at == skip, 'absent field skips only its own update')
        status = sequence(ins, failure, 'mov rbp, qword ptr [rsp + 8]')
        sequence(ins, status, 'mov word ptr [rbp], 0x154', f'mov qword ptr [rbp + 8], {value}',
                 f'jmp {success+11:#x}')
        controls.extend([store, status])
    controls.append(at)
    sequence(ins, at, 'cmp byte ptr [rsp + 0x18], 2', f'je {success:#x}',
             'movzx eax, byte ptr [rsp + 0x18]', 'mov byte ptr [rcx + 0x2aa], al', f'jmp {success:#x}')
    sequence(ins, success, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x1a2', 'mov rax, rbp')
    return controls


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'node #115')
    writer(node)
    print('Linux x86-64 #115', SHA, 'Capstone', capstone.__version__)
    for lo, hi, table, owner, tag, _, success in EXECUTORS:
        ins = decode(node, lo, hi)
        lea = sequence(ins, lo+17, f'mov {owner}, rdx', 'mov r15, rsi', f'mov {tag}, qword ptr [rsi]',
                       f'mov rax, {tag}', 'sub rax, 0x14', 'mov ecx, 0x4d', 'cmovae rcx, rax',
                       'mov qword ptr [rsp + 8], rdi')
        r = ins[lea]
        require(r.mnemonic == 'lea' and r.op_str.startswith('rax, [rip ') and lea+r.size+r.disp == table,
                'switch address')
        sequence(ins, lea+r.size, 'movsxd rcx, dword ptr [rax + rcx*4]', 'add rcx, rax', 'jmp rcx')
        entry = table + 4*90
        start = table + struct.unpack('<i', node.body(entry, entry+4))[0]
        controls = check(ins, start, owner, success)
        for at in controls:
            raw = bytearray(ins[at].bytes)
            raw[-1] ^= 1
            changed, = node.md.disasm(bytes(raw), at)
            try:
                check({**ins, at: changed}, start, owner, success)
            except ValueError:
                continue
            raise AssertionError(f'accepted change at {at:#x}')
        print(f'{lo:#x} table {table:#x} UU {start:#x} success {success:#x}',
              f'{len(controls)} changes rejected')
    print('3 arms, 21 ordered numeric stores and rejections, 3 optional den stores')


if __name__ == '__main__':
    main()
