# SPDX-License-Identifier: MIT
"""Offline #115 scalar bindings on the cross-margin, first flat row path."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
with Path('artifacts/node/115/hl-node').open('rb') as f:
    assert hashlib.file_digest(f, 'sha256').hexdigest() == sha
    elf = ELFFile(f)
    assert elf['e_machine'] == 'EM_X86_64'
    text, eh, rela = [elf.get_section_by_name(n) for n in
                      ('.text', '.eh_frame', '.rela.dyn')]
    code, frames, records = text.data(), eh.data(), rela.data()
    base, frame = text['sh_addr'], eh['sh_addr']
    assert rela['sh_entsize'] == 24
print('RE-007 #3916 nested-risk-069 Linux x86-64 #115', sha)
print('capstone', cs.__version__, 'pyelftools', elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
# FDE VAs from node-115-fde.tsv, pcrel sdata4 for these two CIEs.
for addr, entry, length in [
        (0x4473d10, 0x12a5080, 13269), (0x3beb700, 0xe4ef18, 626),
        (0x3beb980, 0xe4ef68, 994), (0x3db8470, 0x126bde4, 1299),
        (0x44dcf80, 0xec33d4, 548)]:
    size, back, rel, span = struct.unpack_from('<IIiI', frames, entry-frame)
    assert entry + 4 - back in (0xca6ed8, 0x103d604)
    assert entry + 8 + rel == addr and span == length and size >= 12
    body = code[addr-base:addr-base+span]
    decoded = list(md.disasm(body, addr))
    assert sum(i.size for i in decoded) == span
    ins.update((i.address, i) for i in decoded)
    print(f'FDE {entry:#x} {addr:#x}+{span} instructions={len(decoded)} '
          f'sha256={hashlib.sha256(body).hexdigest()}')


def walk(start, end, taken=()):
    """Follow fallthrough except explicit taken edges and direct jumps."""
    pc = start
    path = {}
    while pc != end:
        assert pc not in path
        i = path[pc] = ins[pc]
        pc += i.size
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            target = i.operands[0].imm
            assert target in ins
            if i.mnemonic == 'jmp' or i.address in taken:
                pc = target
        assert i.mnemonic != 'ret'
    assert set(taken) <= path.keys()
    return path


def sequence(start, expected):
    for item in expected.split(';'):
        i = ins[start]
        actual = (i.mnemonic + ' ' + i.op_str).replace('qword ptr ', '').strip()
        assert actual == item, (hex(start), actual, item)
        start += i.size
    return start


def slot(pc):
    i = ins[pc]
    m = i.operands[0].mem
    assert i.mnemonic == 'call' and i.reg_name(m.base) == 'rip'
    return pc + i.size + m.disp


def edges(data):
    sites = (0x4474504, 0x3beb7cf, 0x447494b)
    wanted = {slot(pc) for pc in sites}
    rows = [(va, typ, dest) for va, typ, dest in struct.iter_unpack('<QQq', data)
            if va in wanted]
    assert len(rows) == 2 and all(t == 8 for _, t, _ in rows)
    targets = {va: dest for va, _, dest in rows}
    assert [targets[slot(pc)] for pc in sites] == [
        0x3beb700, 0x3beb980, 0x3beb980], 'producer mismatch'
    return targets


for va, dest in edges(records).items():
    print(f'RELATIVE {va:#x} -> {dest:#x}')
outer = walk(0x44744d6, 0x4474a97, (0x447452d, 0x4474979))
assert [pc for pc, i in outer.items() if i.mnemonic == 'call'] == [
    0x4474504, 0x447494b, 0x4474a92]
assert sequence(0x44744d6, 'mov [rsp + 0x2b8], rdi;mov rax, [rsp + 8];'
                'mov [rsp], rax;mov rbx, [rsp + 0x1a0];mov rsi, rbx;'
                'mov rdx, [rsp + 0xf8];xor ecx, ecx;mov r9, [rsp + 0x2a8]') == 0x4474504
sequence(0x447450a, 'mov [rsp + 0x3f8], rax')
sequence(0x4474518, 'test eax, eax;jne 0x44748d5;movabs r15, 0x8000000000000000;'
         'test bl, 1;je 0x4474929')
assert sequence(0x4474929, 'mov rsi, [rsp + 0x2b8];mov rax, [rsp + 8];'
                'mov [rsp], rax;lea rdi, [rsp + 0x50];xor edx, edx;'
                'xor ecx, ecx;mov r9, [rsp + 0x2a8]') == 0x447494b
cross = walk(0x3beb700, 0x3beb886, (0x3beb720, 0x3beb7ee))
sequence(0x3beb711, 'mov r15, rdi;mov r13, [rsp + 0xc0];cmp rsi, 1;jne 0x3beb7ba')
assert sequence(0x3beb7ba, 'mov [rsp], r13;movzx ecx, cl;movzx r8d, r8b;'
                'lea rdi, [rsp + 0x10];mov rsi, r15;xor edx, edx') == 0x3beb7cf
sequence(0x3beb7d5, 'mov rbx, [rsp + 0x10];mov rcx, [rsp + 0x18];'
         'test rcx, rcx;js 0x3beb924;mov rax, rbx;sub rax, rcx;jno 0x3beb875')
sequence(0x3beb886, 'ret')
assert not any(i.reg_name(r) == 'rax' for pc, i in cross.items()
               if pc >= 0x3beb875 for r in i.regs_access()[1])
sequence(0x3beb99d, 'mov [rsp + 0x20], rdi')
sequence(0x3bebd04, 'mov rax, [rsp + 0x20];mov rcx, [rsp];mov [rax], rcx;'
         'mov [rax + 8], rbp;mov [rax + 0x10], r14;mov rcx, [rsp + 8];'
         'mov [rax + 0x18], rcx')
assert [pc for pc in range(0x3beb980, 0x3bebd62)
        if pc in ins and ins[pc].mnemonic == 'ret'] == [0x3bebd32]
print('A totals @3beb7cf -> available A[0]-A[1]; B totals @447494b -> sret owner+0x50')

# Extract stack data flow. Values saved from B must survive reuse of the
# return buffer for the iterator before the collector receives its address.
def stack(i, n):
    o = i.operands[n]
    assert o.type == cs.CS_OP_MEM and i.reg_name(o.mem.base) == 'rsp'
    assert not o.mem.index and o.size == 8
    return o.mem.disp


sret = stack(outer[0x447493a], 1)
cells = {stack(outer[0x447450a], 0): 'A[0]-A[1]'}
for load, save in [(0x4474951, 0x447495b), (0x4474956, 0x4474963)]:
    a, b = outer[load], outer[save]
    assert a.mnemonic == b.mnemonic == 'mov'
    assert a.operands[0].reg == b.operands[1].reg
    offset = stack(a, 1) - sret
    assert offset in (0, 8, 16, 24)
    cells[stack(b, 0)] = f'B[{offset//8}]'
iterator = stack(outer[0x4474a8a], 1)
assert iterator == sret
sequence(0x4474973, 'mov rcx, [rax];cmp rcx, r15;jne 0x447499f')
sequence(0x447499f, 'mov rdi, [rax + 0x18];test rdi, rdi;je 0x44749d0')
sequence(0x44749f2, 'mov r8d, 2;mov [rsp + 0x50], r8')
writes = []
for pc, i in outer.items():
    if 0x447496b <= pc < 0x4474a92:
        for o in i.operands:
            if o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE:
                start = stack(i, 0)
                assert iterator <= start <= iterator + 0x68
                writes.append(start)
assert writes == list(range(iterator, iterator + 0x70, 8))
assert min(cells) >= iterator + 0x70
sequence(0x4474a8a, 'lea rsi, [rsp + 0x50];mov rdi, rbx;call 0x3db8470')
first = walk(0x3db8470, 0x3db852a, (0x3db84c1, 0x3db84ed))
assert [pc for pc, i in first.items() if i.mnemonic == 'call'] == [0x3db8525]
sequence(0x3db8487, 'lea rax, [rsi + 0x48];mov [rsp], rax;lea r14, [rsp + 8];'
         'mov [rsp + 8], rax')
sequence(0x3db851c, 'mov rdx, [rax];mov rdi, r12;mov rsi, r14;call 0x44dcf80')
# Neither the first-row cursor advance nor a register write can
# replace the borrowed context pointer on this selected path.
for pc, i in first.items():
    if pc > 0x3db8494:
        assert not {'r14', 'r14d'} & {i.reg_name(r) for r in i.regs_access()[1]}
        for o in i.operands:
            if o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE:
                assert pc == 0x3db8499 or pc == 0x3db84e2
ctx = iterator + first[0x3db8487].operands[1].mem.disp
captures = {}
for pc in (0x4474a42, 0x4474a62, 0x4474a72):
    a = outer[pc]
    b = outer[pc+a.size]
    assert a.mnemonic == 'lea' and b.mnemonic == 'mov'
    assert a.operands[0].reg == b.operands[1].reg
    captures[stack(b, 0)-ctx] = stack(a, 1)

leaf = walk(0x44dcf80, 0x44dd0ec)
assert not any({'r12', 'r12d'} & {i.reg_name(r) for r in i.regs_access()[1]}
               for pc, i in leaf.items() if 0x44dcf8e < pc < 0x44dd0d7)
sequence(0x44dcf8e, 'mov r12, [rsi]')
sequence(0x44dcfeb, 'mov rax, [r12 + 8];mov rax, [rax];test rax, rax;je 0x44dd0a0')
sequence(0x44dd048, 'mov rax, [r12 + 0x18];xorps xmm0, xmm0;'
         'cvtsi2sd xmm0, [rax];divsd xmm3, xmm1;mulsd xmm0, xmm3')
sequence(0x44dd0d7, 'mov r12, [r12 + 0x20];mov r15, [r12];mov rax, r15;'
         'sub rax, rbp;jo 0x44dd155;mov [r12], rax')


def bind(mapping):
    result = {}
    for pc, name in [(0x44dcfeb, 'total'), (0x44dd048, 'scale'), (0x44dd0d7, 'acc')]:
        field = leaf[pc].operands[1].mem.disp
        result[name] = cells[mapping[field]]
    assert result == dict(total='B[2]', scale='A[0]-A[1]', acc='B[0]'), 'capture mismatch'
    return result


print('CFG instructions owner/cross/collector/leaf', *map(len, (outer, cross, first, leaf)))
for field, cell in sorted(captures.items()):
    print(f'ctx+{field:#x} -> owner+{cell:#x} <- {cells[cell]}')
print(bind(captures))


def reject(check, data, reason):
    try:
        check(data)
    except AssertionError as error:
        assert str(error) == reason
        print('REJECT', reason)
    else:
        raise AssertionError('accepted corrupt input')


bad = bytearray(records)
pos = records.index(struct.pack('<QQq', slot(0x447494b), 8, 0x3beb980))
struct.pack_into('<q', bad, pos+16, 0x3beb700)
reject(edges, bad, 'producer mismatch')
swapped = captures.copy()
swapped[8], swapped[32] = swapped[32], swapped[8]
reject(bind, swapped, 'capture mismatch')
