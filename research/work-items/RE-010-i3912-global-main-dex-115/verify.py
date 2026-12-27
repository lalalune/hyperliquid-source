"""#3912 static checks for three VoteGlobal writes in all three #115 executor FDEs."""
import csv
import hashlib
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-action-wire-closing-table'))
import close
from unwind_compare_115 import require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXECUTORS = [
    (0x28cd7a0, 0x28d8ac4, 0x5fc024, 'r12', 'r14', 0x7c0, 0x28d5e01),
    (0x538cd30, 0x5397b4d, 0x92246c, 'r13', 'rbp', 0x7c0, 0x5394e95),
    (0x5397b50, 0x53a296d, 0x9226b4, 'r13', 'rbp', 0x1330, 0x539fcb5),
]
VOTES = {29: ('k', 0x508), 31: ('m', 0x4b8), 35: ('q', 0x4c0), 78: ('jj', 0x509)}
SLOT = 0x64e6ad8


def sequence(ins, addr, *expected):
    for text in expected:
        require(addr in ins, f'{addr:#x} not an instruction')
        row = ins[addr]
        actual = (row.mnemonic + ' ' + row.op_str).strip()
        require(actual == text, f'{addr:#x}: {actual} != {text}')
        addr += row.size
    return addr


def decode(node, lo, hi):
    require(node.ends.get(lo) == hi, 'FDE extent')
    ins = {r.address: r for r in node.md.disasm(node.body(lo, hi), lo)}
    require(sum(i.size for i in ins.values()) == hi - lo, 'incomplete decode')
    return ins


def check_lookup(node):
    require(node.dynamic[SLOT] == (8, 0x446b3f0), 'DEX indexer')
    ins = decode(node, 0x446b3f0, 0x446b461)
    sequence(ins, 0x446b3f5, 'cmp rsi, qword ptr [rdi + 0x10]', 'jae 0x446b41d',
             'imul rbx, rsi, 0x510', 'add rbx, qword ptr [rdi + 8]',
             'mov word ptr [rsp], 0x156', 'mov rdi, rsp', 'call 0x44e0810',
             'mov rax, rbx', 'add rsp, 0x70', 'pop rbx', 'ret')
    sequence(ins, 0x446b41d, 'mov word ptr [rsp], 0x156')
    require(ins[0x446b440].mnemonic == 'call', 'missing unwrap')
    sequence(ins, 0x446b446, 'ud2')


def arm(ins, at, word, owner, base, success):
    if word == 31:
        chain = 0x170a if base == 0x1330 else 0xb9a
        at = sequence(ins, at, 'mov rbx, qword ptr [r15 + 8]', f'movzx ebp, byte ptr [{owner} + {chain:#x}]')
    elif word == 35:
        at = sequence(ins, at, 'mov rbx, qword ptr [r15 + 8]', 'movabs rax, 0xccccccccccccccc', 'cmp rbx, rax')
    else:
        at = sequence(ins, at, 'movzx ebx, byte ptr [r15 + 8]')
        if word == 78:
            at = sequence(ins, at, 'cmp bl, 0x33')
    failure = '-'
    if word in (35, 78):
        branch = ins[at]
        require(branch.mnemonic == 'jae', 'unsigned bound')
        reject = branch.operands[0].imm
        at += branch.size
        status, detail = ((0x154, 'qword ptr [rbp + 8], rbx') if word == 35
                          else (0x42, 'byte ptr [rbp + 2], bl'))
        sequence(ins, reject, 'mov rbp, qword ptr [rsp + 8]', f'mov word ptr [rbp], {status:#x}',
                 'mov ' + detail, f'jmp {success+11:#x}')
        failure = hex(reject)
    at = sequence(ins, at, f'add {owner}, {base:#x}', f'mov rdi, {owner}', 'xor esi, esi')
    call = ins[at]
    require(call.mnemonic == 'call' and call.op_str.startswith('qword ptr [rip + ')
            and at + call.size + call.disp == SLOT, 'main DEX call')
    write = at + call.size
    if word == 31:
        limit = sequence(ins, write, 'movabs rcx, 0xccccccccccccccc', 'cmp rbx, rcx')
        require(ins[limit].mnemonic == 'jae', 'shortfall numeric bound')
        invalid = ins[limit].operands[0].imm
        sequence(ins, invalid, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x154',
                 'mov qword ptr [rbp + 8], rbx', f'jmp {success+11:#x}')
        cap = sequence(ins, limit + ins[limit].size, 'cmp bpl, 3',
                       'movabs rcx, 0xe8d4a51000', 'movabs rdx, 0x48c27395000',
                       'cmove rdx, rcx', 'cmp rbx, rdx')
        require(ins[cap].mnemonic == 'ja', 'strict chain cap')
        high = ins[cap].operands[0].imm
        sequence(ins, high, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x40', f'jmp {success+11:#x}')
        failure = f'{invalid:#x},{high:#x}'
        write = cap + ins[cap].size
    field = VOTES[word][1]
    store = f'mov qword ptr [rax + {field:#x}], rbx' if word in (31, 35) else f'mov byte ptr [rax + {field:#x}], bl'
    sequence(ins, write, store, f'jmp {success:#x}')
    return hex(at), failure


def controls(node, ins, start, call, failure, owner, base, success):
    # Change the jj threshold, GOT address, store displacement and error tag.
    # Decode the altered instruction again in isolation. Never modify the ELF.
    for addr in (start + 5, int(call, 16), int(call, 16) + 6, int(failure, 16) + 5):
        raw = bytearray(ins[addr].bytes)
        raw[-1] ^= 1
        replacement, = node.md.disasm(bytes(raw), addr)
        try:
            arm({**ins, addr: replacement}, start, 78, owner, base, success)
        except ValueError:
            continue
        raise AssertionError(f'accepted corruption at {addr:#x}')


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'target')
    check_lookup(node)
    table = HERE.parent / 'RE-005-node115-global-votes/selectors.tsv'
    with table.open() as f:
        names = {int(r['word']): r for r in csv.DictReader(f, delimiter='\t')}
    print('Linux x86-64 node #115', SHA, 'Capstone', capstone.__version__)
    print('executor table word key arm lookup failure success field')
    for lo, hi, table, owner, tag, base, success in EXECUTORS:
        ins = decode(node, lo, hi)
        at = sequence(ins, lo + 17, f'mov {owner}, rdx', 'mov r15, rsi', f'mov {tag}, qword ptr [rsi]',
                      f'mov rax, {tag}', 'sub rax, 0x14', 'mov ecx, 0x4d', 'cmovae rcx, rax',
                      'mov qword ptr [rsp + 8], rdi')
        lea = ins[at]
        require(lea.mnemonic == 'lea' and lea.op_str.startswith('rax, [rip ')
                and at + lea.size + lea.disp == table, 'vote table')
        sequence(ins, at + lea.size, 'movsxd rcx, dword ptr [rax + rcx*4]', 'add rcx, rax', 'jmp rcx')
        targets = [table + x for x in struct.unpack('<114i', node.body(table, table + 456))]
        require(len(set(targets)) == 114 and set(targets) <= ins.keys(), 'vote entries')
        sequence(ins, success, 'mov rbp, qword ptr [rsp + 8]', 'mov word ptr [rbp], 0x1a2', 'mov rax, rbp')
        for word, (key, field) in VOTES.items():
            require(names[word]['key'] == key and int(names[word]['index']) == word-20, 'wire name')
            start = targets[word-20]
            call, error = arm(ins, start, word, owner, base, success)
            if word == 78:
                controls(node, ins, start, call, error, owner, base, success)
            print(hex(lo), hex(table), word, key, hex(start), call, error, hex(success), hex(field))
    print('12 paths verified, 12 corruptions rejected. No complete executor comparison.')


if __name__ == '__main__':
    main()
