"""RE-010 #3912. Static #115 checks for N, gg, pp and qqq in three VoteGlobal executors."""
import csv
import hashlib
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-main-dex-115'))
from verify import EXECUTORS, SHA, close, decode, require, sequence

WORDS = {58: 'N', 75: 'gg', 83: 'pp', 130: 'qqq'}
LIMIT = 0x0ccc_cccc_cccc_cccc


def check_writers(node):
    with (HERE.parent / 'RE-005-node115-global-votes/selectors.tsv').open() as f:
        names = {int(r['word']): r for r in csv.DictReader(f, delimiter='\t')}

    def literal(at, value):
        op = next(node.md.disasm(node.body(at, at + 7), at))
        require(op.mnemonic == 'lea' and 'rip ' in op.op_str, 'name operand')
        ptr = at + op.size + op.disp
        require(node.body(ptr, ptr + len(value)) == value.encode(), value)

    for word, lea in zip(WORDS, [0x28ee070, 0x28ee382, 0x28ed4da, 0x28ebe62], strict=True):
        row = names[word]
        require(row['key'] == WORDS[word] and int(row['index']) == word-20, 'selector')
        require(int(row['target'], 16) <= lea < int(row['target'], 16) + 20, 'writer arm')
        literal(lea, row['key'])

    def at(ip, *ops):
        ins = {r.address: r for r in node.md.disasm(node.body(ip, ip+32), ip)}
        sequence(ins, ip, *ops)

    # Struct order need not agree with the offsets in the compiled enum.
    for ip, field in [(0x28ee0fc, 's'), (0x28ee123, 'j'), (0x28ee40e, 'i'),
                      (0x28ee435, 's'), (0x28e718a, 'n'), (0x28e71c7, 'm')]:
        literal(ip, field)
    at(0x28ee0a6, 'lea r8, [r14 + 8]')
    at(0x28ee110, 'call 0x25c7630')
    at(0x28ee11f, 'add r14, 0x10')
    at(0x28ee137, 'mov r8, r14', 'call 0x25c7630')
    at(0x28ee3b8, 'lea r8, [r14 + 0x10]')
    at(0x28ee431, 'add r14, 8')
    at(0x28ee449, 'mov r8, r14', 'call 0x25c9630')
    at(0x28ed4cf, 'add r14, 8')
    at(0x28ebe57, 'add r14, 8')
    at(0x28ebe7e, 'call 0x26205f0')
    at(0x26206a9, 'call 0x2281920')
    at(0x228199a, 'cmp qword ptr [r15], 0')
    at(0x22819a3, 'mov rsi, r15', 'call 0x28e7110')
    at(0x28e711e, 'mov r15, rsi')
    at(0x28e71a4, 'mov rdx, qword ptr [r15 + 8]')
    at(0x28e71e1, 'mov rdx, qword ptr [r15]')


def branch(ins, at, kind):
    require(at in ins and ins[at].mnemonic == kind, f'{at:#x}: {kind}')
    r = ins[at]
    require(r.operands[0].type == capstone.CS_OP_IMM and r.operands[0].imm in ins, 'target')
    return at + r.size, r.operands[0].imm


def arm(ins, start, word, owner, base, success):
    def reject(at, detail):
        sequence(ins, at, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x154',
                 'mov qword ptr [rbp + 8], ' + detail, f'jmp {success+11:#x}')

    shift = base - 0x7c0
    if word == 58:
        test = sequence(ins, start, f'movabs rcx, {LIMIT:#x}', 'mov rdx, qword ptr [r15 + 8]',
                        'mov rax, qword ptr [r15 + 0x10]', 'test rdx, rdx')
        check, second = branch(ins, test, 'je')
        store, failure = branch(ins, sequence(ins, check, 'cmp rdx, rcx'), 'jae')
        reject(failure, 'rdx')
        require(sequence(ins, store, f'mov qword ptr [{owner} + {0xdf8+shift:#x}], rdx') == second,
                's store before j check')
        check, end = branch(ins, sequence(ins, second, 'test rax, rax'), 'je')
        require(end == success, 'j absent')
        last, failure = branch(ins, sequence(ins, check, 'cmp rax, rcx'), 'jae')
        reject(failure, 'rax')
        sequence(ins, last, f'mov qword ptr [{owner} + {0xf00+shift:#x}], rax', f'jmp {success:#x}')
        return [start, test, store, last]
    if word == 75:
        test = sequence(ins, start, 'mov rax, qword ptr [r15 + 8]', f'movabs rcx, {LIMIT:#x}', 'cmp rax, rcx')
        begin, failure = branch(ins, test, 'jae')
        reject(failure, 'rax')
        cap = sequence(ins, begin, f'lea rcx, [{owner} + {0x2fd0+shift:#x}]', f'add {owner}, {0x3380+shift:#x}',
                       'cmp byte ptr [r15 + 0x10], 0', f'cmove {owner}, rcx')
        year = sequence(ins, cap, 'cmp rax, 0x2a300', 'mov ecx, 0x2a300', 'cmovb rcx, rax', 'imul rcx, rcx, 0x3e8')
        store = sequence(ins, year, f'movabs rax, {31_536_000_000:#x}', 'xor edx, edx', 'div rcx')
        sequence(ins, store, f'mov qword ptr [{owner} + 0x3a0], rcx',
                 f'mov qword ptr [{owner} + 0x3a8], rax', f'jmp {success:#x}')
        return [begin, cap, year, store]
    if word == 130:
        test = sequence(ins, start, 'mov rcx, qword ptr [r15 + 8]', 'test rcx, rcx')
        present, store = branch(ins, test, 'je')
        fail_n = sequence(ins, present, 'mov rax, qword ptr [r15 + 0x10]', f'movabs rsi, {LIMIT:#x}',
                          'mov rdx, rax', 'cmp rax, rsi')
        check_m, error = branch(ins, fail_n, 'jae')
        fail_m, end = branch(ins, sequence(ins, check_m, 'cmp rcx, rsi'), 'jb')
        require(end == store and sequence(ins, fail_m, 'mov rdx, rcx') == error, 'm after n')
        sequence(ins, error, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x154',
                 'mov qword ptr [rbp + 8], rdx', 'mov qword ptr [rbp + 0x10], rax', f'jmp {success+11:#x}')
        sequence(ins, store, f'mov qword ptr [{owner} + 0x660], rcx',
                 f'mov qword ptr [{owner} + 0x668], rax', f'jmp {success:#x}')
        return [test, present, fail_n, store]
    require(word == 83, 'unknown word')
    empty = sequence(ins, start, f'mov rax, qword ptr [{owner} + {base+16:#x}]', 'test rax, rax')
    begin, end = branch(ins, empty, 'je')
    require(end == success, 'no row required')
    # For n >= 1 the high-product shift recovers n-1 exactly from (n-1)*81.
    magic = 0xca4587e6b74f033
    require(magic*81 == 2**66+35 and 35*(2**64//0x510) < 2**66, 'stride reciprocal')
    remainder = sequence(ins, begin, 'movzx ecx, byte ptr [r15 + 8]',
                         f'mov rsi, qword ptr [{owner} + {base+8:#x}]', 'imul rdi, rax, 0x510',
                         'lea r8, [rdi - 0x510]', 'mov rax, r8', 'shr rax, 4', f'movabs rdx, {magic:#x}',
                         'mul rdx', 'shr rdx, 2', 'mov r9d, edx', 'not r9d', 'mov rax, rsi', 'test r9b, 7')
    setup, groups = branch(ins, remainder, 'je')
    one = sequence(ins, setup, 'inc edx', 'and edx, 7', 'neg rdx', 'mov rax, rsi')
    after = sequence(ins, one, 'mov byte ptr [rax + 0x140], cl', 'add rax, 0x510',
                     'inc rdx', f'jne {one:#x}')
    require(after == groups, 'remainder joins group test')
    loop = sequence(ins, groups, 'cmp r8, 0x2370', f'jb {success:#x}', 'add rsi, rdi')
    finish = sequence(ins, loop, *(f'mov byte ptr [rax + {0x140+i*0x510:#x}], cl' for i in range(8)))
    sequence(ins, finish, 'add rax, 0x2880', 'cmp rax, rsi', f'jne {loop:#x}', f'jmp {success:#x}')
    return [start, one, groups, finish]


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'node #115')
    check_writers(node)
    print('Linux x86-64 #115', SHA, 'Capstone', capstone.__version__)
    print('executor table word key arm success changed operands rejected')
    for lo, hi, table, owner, tag, base, success in EXECUTORS:
        ins = decode(node, lo, hi)
        lea = sequence(ins, lo+17, f'mov {owner}, rdx', 'mov r15, rsi', f'mov {tag}, qword ptr [rsi]',
                       f'mov rax, {tag}', 'sub rax, 0x14', 'mov ecx, 0x4d', 'cmovae rcx, rax',
                       'mov qword ptr [rsp + 8], rdi')
        r = ins[lea]
        require(r.mnemonic == 'lea' and r.op_str.startswith('rax, [rip ') and lea+r.size+r.disp == table, 'switch')
        sequence(ins, lea+r.size, 'movsxd rcx, dword ptr [rax + rcx*4]', 'add rcx, rax', 'jmp rcx')
        sequence(ins, success, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x1a2', 'mov rax, rbp')
        for word, name in WORDS.items():
            offset = table + (word-20)*4
            start = table + struct.unpack('<i', node.body(offset, offset+4))[0]
            args = start, word, owner, base, success
            controls = arm(ins, *args)
            for at in controls:
                raw = bytearray(ins[at].bytes)
                raw[-1] ^= 1
                changed, = node.md.disasm(bytes(raw), at)
                try:
                    arm({**ins, at: changed}, *args)
                except ValueError:
                    continue
                raise AssertionError(f'accepted change at {at:#x}')
            print(hex(lo), hex(table), word, name, hex(start), hex(success), *(hex(a) for a in controls))
    print('12 arms verified, 48 corruptions rejected. No whole executor comparison.')


if __name__ == '__main__':
    main()
