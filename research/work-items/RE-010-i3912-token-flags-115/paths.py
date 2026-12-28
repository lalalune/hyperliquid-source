"""#3912. Follow vote words 90 and 91 through the three #115 token checks."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-main-dex-115'))
from verify import EXECUTORS, SHA, close, decode, require, sequence

# helper, Result collector, vector collector, checked next, search, ww setter
PATHS = [
    (0x28faf90, 0x2784600, 0x235adf0, 0x2707850, 0x24c9340, 0x2bedcb0),
    (0x53c3c00, 0x50faf90, 0x5b9e440, 0x4fea5c0, 0x57f56b0, 0x54c8980),
    (0x53c3830, 0x50f9f80, 0x5b9f8a0, 0x4fea5c0, 0x57f56b0, 0x54c8710),
]


def target(ins, ip):
    op = ins[ip]
    require(op.mnemonic == 'call' and op.operands[0].type == capstone.CS_OP_IMM, 'direct call')
    return op.operands[0].imm


def rip(op):
    require('rip ' in op.op_str, 'expected RIP operand')
    return op.address + op.size + op.disp


def row_check(node, step):
    # Compare with the compiled iterator adapter, retaining each actual call target.
    packet = HERE.parent / 'RE-017-i3924-checked-bool-shunt-next'
    record, = json.loads((packet/'records.json').read_text())['records']
    source = (packet/'bodies.bin').read_bytes()
    require(hashlib.sha256(source).hexdigest() == record['source_body_sha256'], 'compiled iterator')
    ins = decode(node, step, step+220)
    expected = (0x24441a0, 0x29ec3c0) if step == 0x2707850 else (0x51db260, 0x5630000)
    raw = node.body(step, step+220)
    ignore = set()
    for field, dest in zip(record['relocations'], (*expected, 0x63f0a50), strict=True):
        offset = field['offset']
        require((field['kind'], field['width'], field['addend']) == (4, 4, -4), 'PLT32')
        require(target(ins, step+offset-1) == dest, 'iterator call')
        ignore.update(range(offset, offset+4))
    differences = [i for i in range(220) if raw[i] != source[i]]
    require(len(ignore) == 12 and set(differences) <= ignore, 'iterator fixed bytes')
    sequence(ins, step+0x5e, 'mov rax, qword ptr [r14 + 0x48]', 'cmp r15, qword ptr [rax + 0xb8]',
             f'jae {step+0xa0:#x}')
    sequence(ins, step+0x93, 'mov rax, qword ptr [r14 + 0x48]', 'cmp r15, qword ptr [rax + 0xb8]',
             f'jb {step+0xbe:#x}')
    sequence(ins, step+0xaf, 'mov word ptr [rbx], 0xfa', 'mov qword ptr [rbx + 8], r15', 'mov dl, 2')
    print(f'next {step:#x} fixed 208/208 raw differences {differences} calls',
          *(hex(i) for i in (*expected, 0x63f0a50)))


def validate(ins, start, collect, search):
    sequence(ins, start+0x1f, 'mov r12, qword ptr [rax + 0x18]', 'cmp r12, 0xb', f'jb {start+0x4c:#x}')
    sequence(ins, start+0x336, 'mov word ptr [rbx], 0x158', 'mov qword ptr [rbx + 0x20], r12')
    sequence(ins, start+0x4c, 'mov r14, rdx')
    sequence(ins, start+0xbe, 'mov qword ptr [rsp + 0x138], r14', 'mov rdi, rsp',
             'lea rsi, [rsp + 0xf0]', f'call {collect:#x}', 'movzx eax, word ptr [rsp]',
             'cmp eax, 0x1a2', f'jne {start+0x181:#x}')
    sequence(ins, start+0x1f9, 'mov word ptr [rbx], ax')
    sequence(ins, start+0x11f, 'xor edx, edx')
    sequence(ins, start+0x165, 'je ' + hex(start+0x378))
    require(rip(ins[start+0x24f]) == 0x459348, 'zero lookup')
    sequence(ins, start+0x256, 'mov rdi, rsp', f'call {search:#x}', 'test rax, rax',
             f'je {start+0x378:#x}', 'cmp dword ptr [r14 + 0x80], 1', f'jne {start+0x360:#x}',
             'mov rax, qword ptr [r14 + 0x88]', 'mov qword ptr [rsp + 0x78], rax')
    sequence(ins, start+0x2d5, 'je ' + hex(start+0x378))
    sequence(ins, start+0x34e, 'mov rdi, rsp', 'lea rsi, [rsp + 0x78]', f'call {search:#x}',
             'test rax, rax', f'je {start+0x378:#x}')
    sequence(ins, start+0x371, 'mov word ptr [rbx], 0x1a2', f'jmp {start+0x33f:#x}',
             'mov word ptr [rbx], 0xfa')


def paths(node, executor, chain):
    lo, hi, table, owner, _, _, success = executor
    helper, collect, vector, step, search, setter = chain
    ins = decode(node, lo, hi)
    failure = set()
    for i, name in enumerate(('ww', 'xx')):
        entry = table + 4*(70+i)
        start = table + struct.unpack('<i', node.body(entry, entry+4))[0]
        branch = sequence(ins, start, 'add r15, 8', 'lea rdi, [rsp + 0x20]', 'mov rsi, r15',
                          f'mov rdx, {owner}', f'call {helper:#x}', 'movzx eax, word ptr [rsp + 0x20]',
                          'cmp eax, 0x1a2')
        require(ins[branch].mnemonic == 'jne', 'error propagation')
        failure.add(ins[branch].operands[0].imm)
        buf = (0xb30 if lo == 0x28cd7a0 else 0xb10) + i*32
        at = sequence(ins, branch+ins[branch].size, 'movdqu xmm0, xmmword ptr [rsp + 0x28]',
                      'movupd xmm1, xmmword ptr [rsp + 0x38]',
                      f'movdqa xmmword ptr [rsp + {buf:#x}], xmm0',
                      f'movapd xmmword ptr [rsp + {buf+16:#x}], xmm1')
        if name == 'ww':
            sequence(ins, at, 'lea rdi, [rsp + 0x20]', f'lea rdx, [rsp + {buf:#x}]',
                     f'mov rsi, {owner}', f'call {setter:#x}')
        else:
            merge = sequence(ins, at, f'add {owner}, 0x3d0', f'lea rdi, [rsp + {buf:#x}]',
                             f'mov rsi, {owner}')
            require(ins[merge].mnemonic == 'call' and node.dynamic[rip(ins[merge])] == (8, 0x44da4f0),
                    'merge destination')
            sequence(ins, merge+ins[merge].size, f'jmp {success:#x}')
        print(hex(lo), name, hex(start), 'validator', hex(helper), 'setter', hex(setter if not i else 0x44da4f0))
    require(len(failure) == 1, 'shared error exit')
    sequence(ins, failure.pop(), 'mov rcx, qword ptr [rsp + 0x40]')
    check = decode(node, helper, helper+963)
    validate(check, helper, collect, search)
    for offset in (0x23, 0xd1, 0x259, 0x267, 0x336, 0x356, 0x371, 0x378):
        ip = helper+offset
        raw = bytearray(check[ip].bytes)
        raw[-1] ^= 1
        changed, = node.md.disasm(bytes(raw), ip)
        try:
            validate({**check, ip: changed}, helper, collect, search)
        except ValueError:
            continue
        raise AssertionError(f'accepted altered operand at {ip:#x}')
    calls = [collect, vector, step]
    if lo == 0x28cd7a0:
        calls.insert(1, 0x2cfda80)
    for a, b in zip(calls, calls[1:]):
        code = decode(node, a, node.ends[a])
        hits = [ip for ip, r in code.items() if r.mnemonic == 'call' and r.operands[0].type == capstone.CS_OP_IMM
                and target(code, ip) == b]
        require(len(hits) == (2 if b == step else 1), 'collection path')
    print('collection', *(hex(ip) for ip in calls))


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'Linux x86-64 node #115')
    print('Linux x86-64 #115', SHA, 'Capstone', capstone.__version__)
    for i, start in enumerate((0x28ec162, 0x28ec67c)):
        code = {r.address: r for r in node.md.disasm(node.body(start, start+40), start)}
        addr = rip(code[start+11])
        require(node.body(addr, addr+2) == (b'ww', b'xx')[i], 'selector name')
        sequence(code, start+29, f'mov r8d, {70+i:#x}')
    require(node.body(0x459348, 0x459350) == bytes(8), 'reserved zero')
    merge = decode(node, 0x44da4f0, 0x44da73e)
    sequence(merge, 0x44da501, 'mov rbx, rsi')
    for at in (0x44da5e1, 0x44da618):
        sequence(merge, at, 'mov qword ptr [rsp + 0x48], rax', 'test cl, cl', 'je 0x44da580')
    sequence(merge, 0x44da5ea, 'jmp 0x44da625')
    sequence(merge, 0x44da580, 'mov rdi, rbx', 'mov rsi, r12', 'call 0x3902c90')
    sequence(merge, 0x44da625, 'mov rcx, qword ptr [rbx]', 'test rcx, rcx', 'je 0x44da6a0')
    sequence(merge, 0x44da673, 'test edi, edi', 'je 0x44da58b')
    sequence(merge, 0x44da6bf, 'mov rdi, r14', 'mov rsi, r15', 'call 0x370e120', 'jmp 0x44da58b')
    for step in (0x2707850, 0x4fea5c0):
        row_check(node, step)
    for executor, path in zip(EXECUTORS, PATHS, strict=True):
        paths(node, executor, path)
    print('6 arms, 3 validators, 24 changes rejected, no new window credit')


if __name__ == '__main__':
    main()
