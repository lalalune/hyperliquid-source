# SPDX-License-Identifier: MIT
"""Offline #115 JSON exchange.oh -> OraclePxs binding. Run from repository root."""
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

sha = lambda b: hashlib.sha256(b).hexdigest()
parent = Path(__file__).resolve().parent.parent / 'RE-007-node115-risk-state-codecs'
records = json.loads((parent / 'records.json').read_text())
target = Path(records['target']['path'])
digest = sha(target.read_bytes())
assert digest == records['target']['sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest)
root, field, ranges, row, payload = 0x2c6c800, 0x2ce5cc0, 0x25a5750, 0x25fabc0, 0x2d18300
starts = (root, field, ranges, row, payload)
with target.open('rb') as file:
    elf = ELFFile(file)
    assert elf['e_machine'] == 'EM_X86_64'
    sections = [(s['sh_addr'], s.data()) for s in
                map(elf.get_section_by_name, ['.text', '.rodata', '.eh_frame'])]


def read(addr, size):
    for base, data in sections:
        if base <= addr and addr + size <= base + len(data):
            return data[addr-base:addr-base+size]
    raise ValueError(hex(addr))


catalogue = {w['start']: w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
             if w['start'] in (*starts, 0x2506190, 0x2597d70, 0x26077c0)}
for a, w in sorted(catalogue.items()):
    assert sha(read(a, w['bytes'])) == w['target_body_sha256']
    print(w['id'], 'raw', w['raw_equal_bytes'], '/', w['bytes'])
assert catalogue[payload]['component'] == 'risk'
assert all(a in catalogue for a in (field, 0x2506190, 0x2597d70, 0x26077c0))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins, succ = {}, {}
for line in open('work/index/node-115-fde.tsv'):
    if not line.startswith('0x'):
        continue
    cols = line.split()
    a = int(cols[0], 16)
    if a not in starts:
        continue
    end, fde = int(cols[1], 16), int(cols[4], 16)
    length, back, delta, size = struct.unpack('<IIiI', read(fde, 16))
    assert length >= 12 and fde+4-back == int(cols[5], 16) == 0xca6ed8
    assert fde+8+delta == a and a+size == end
    body = read(a, size)
    decoded = {i.address: i for i in md.disasm(body, a)}
    assert sum(i.size for i in decoded.values()) == size
    ins.update(decoded)
    for pc, i in decoded.items():
        edges = []
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            dest = i.operands[0].imm
            if dest in decoded:
                edges.append(dest)
            else:
                assert pc == 0x2ce5cd4 and dest == ranges
        if i.mnemonic not in ('ret', 'jmp', 'ud2') and pc+i.size < end:
            edges.append(pc+i.size)
        succ[pc] = edges
    print(f'FDE {fde:x} {a:x}..{end:x} size={size} sha256={sha(body)}')


def reachable(a, avoid=None):
    seen, todo = set(), [a]
    while todo:
        p = todo.pop()
        if p != avoid and p not in seen:
            seen.add(p)
            todo.extend(succ[p])
    return seen


def chain(a, *points):
    live = reachable(a)
    for prev, pc in zip((a, *points), points):
        assert pc in live and pc not in reachable(a, prev), (hex(prev), hex(pc))


def sequence(pc, expected):
    for expr in expected.split(';'):
        i = ins[pc]
        actual = (i.mnemonic + ' ' + i.op_str).strip()
        assert actual == expr, (hex(pc), actual, expr)
        pc += i.size


def key(pc, expected, data=read):
    i = ins[pc]
    assert i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip ')
    addr = pc+i.size+i.operands[1].mem.disp
    value = data(addr, len(expected))
    if value != expected:
        raise ValueError('key mismatch')
    print(f'{pc:x} -> {addr:x}', value.decode())


chain(root, 0x2c6c819, 0x2c6d089, 0x2c6d093)
sequence(0x2c6c819, 'mov rbx, rdi')
assert not any(cs.x86.X86_REG_RBX in i.regs_access()[1] for p, i in ins.items()
               if 0x2c6c819 < p < 0x2c6d089)
sequence(0x2c6d089, 'lea rsi, [rbx + 0x3d78];mov rdi, rsp;call 0x2ce5cc0;test rax, rax;jne 0x2c6d17b')
sequence(field, 'cmp byte ptr [rdi], 0;jne 0x2ce5cd9;mov rcx, rsi')
key(0x2ce5cc8, b'oh')
sequence(0x2ce5ccf, 'mov edx, 2;jmp 0x25a5750')
chain(ranges, 0x25a575e, 0x25a5764, 0x25a57a1, 0x25a57dd, 0x25a5898, 0x25a58a2, 0x25a58ba)
sequence(0x25a575e, 'mov rbx, rcx;mov r14, rdi;call 0x26077c0')
sequence(0x25a5793, 'mov word ptr [rax + rsi], 0x203a')
sequence(0x25a57a1, 'mov rdx, qword ptr [rbx + 0x18];test rdx, rdx;je 0x25a57d6;'
         'mov rcx, qword ptr [rbx];mov rax, qword ptr [rbx + 0x10];xor esi, esi;'
         'cmp rax, rcx;cmovae rsi, rcx;sub rax, rsi;mov rsi, rcx;sub rsi, rax;'
         'mov r14, rdx;sub r14, rsi;ja 0x25a57dd;add rdx, rax;xor r14d, r14d;'
         'mov rcx, rdx;jmp 0x25a57dd;xor eax, eax;xor ecx, ecx;xor r14d, r14d;'
         'mov rsi, qword ptr [rbx + 8];shl rax, 3;lea rdx, [rax + rax*4];'
         'lea rdi, [rsi + rdx];shl rcx, 3;lea rax, [rcx + rcx*4];lea rcx, [rsi + rax];'
         'lea r8, [r14 + r14*4];lea r8, [rsi + r8*8];mov qword ptr [rsp + 0x18], rdi;'
         'mov qword ptr [rsp + 0x20], rcx;mov qword ptr [rsp + 0x28], rsi;mov qword ptr [rsp + 0x30], r8')
sequence(0x25a5898, 'lea rdi, [rsp + 0x18];lea rsi, [rsp + 8];call 0x25fabc0;test rax, rax;'
         'jne 0x25a59ab;lea rdi, [rsp + 0x28];lea rsi, [rsp + 8];call 0x25fabc0;test rax, rax;jne 0x25a59ab')
assert 0x25a58ba not in reachable(0x25a59ab)
chain(row, 0x25fabce, 0x25fac10, 0x25fad3d, 0x25fadc0, 0x25fade1, 0x25fae11,
      0x25faea0, 0x25faeb1, 0x25faf6f, 0x25faf78, 0x25faf93)
sequence(0x25fabce, 'mov rdx, qword ptr [rdi];mov qword ptr [rsp + 0x18], rdi;'
         'mov rax, qword ptr [rdi + 8];mov qword ptr [rsp + 0x30], rax;cmp rdx, rax;je 0x25fb09b')
sequence(0x25fac10, 'mov qword ptr [rsp + 0x28], rdx;add rdx, 0x28;mov rcx, qword ptr [rsp + 0x18];'
         'mov qword ptr [rsp + 0x20], rdx;mov qword ptr [rcx], rdx')
sequence(0x25fad3d, 'mov byte ptr [rax + r12], 0x5b')
sequence(0x25fadc0, 'mov rax, qword ptr [rsp + 0x28];mov qword ptr [rsp + 0x38], rax;'
         'lea rax, [rsp + 0x38];mov qword ptr [rsp + 0x40], rax;mov rbx, qword ptr [rsp + 8];'
         'mov rdi, rbx;lea rsi, [rsp + 0x40];call 0x2506190;test rax, rax;jne 0x25fb09d')
sequence(0x25fae11, 'mov word ptr [rax + rbp], 0xa2c')
sequence(0x25faea0, 'mov rdi, qword ptr [rsp + 0x28];add rdi, 0x10;mov rbx, qword ptr [rsp + 8];'
         'mov rsi, rbx;call 0x2d18300;test rax, rax;jne 0x25fb09d')
sequence(0x25faf6f, 'mov rcx, qword ptr [rsp + 0x20]')
sequence(0x25faf78, 'mov byte ptr [rax + r12], 0x5d')
sequence(0x25faf8b, 'mov rdx, rcx;cmp rcx, qword ptr [rsp + 0x30];jne 0x25fac10')
assert not reachable(0x25fb09d).intersection((0x25faeb1, 0x25fac10))
chain(payload, 0x2d1831c, 0x2d18354, 0x2d18366)
sequence(0x2d1831c, 'mov rbx, rdi')
key(0x2d18354, b'pxs2')
sequence(0x2d1835b, 'mov rdi, rsp;mov edx, 4;mov rcx, rbx;call 0x2597d70')
print('exchange+3d78 -> oh -> slices 25a58a2/25a58ba -> row+10 at 25faeb1 -> pxs2')

# Compare the actual saved child object excerpt, before any relocation masking.
r = next(r for r in records['records'] if r['start'] == payload)
off, n = r['source_offset'], r['built_bytes']
source = (parent / 'bodies.bin').read_bytes()[off:off+n]
assert sha(source) == r['source_body_sha256']
actual = read(payload, n)
diff = [i for i in range(n) if source[i] != actual[i]]
assert diff == catalogue[payload]['raw_difference_offsets']
fields = set()
for rel in r['relocations']:
    p = rel['offset']
    assert rel['width'] == 4 and rel['addend'] == -4 and rel['kind'] in (2, 4, 9)
    fields.update(range(p, p+4))
    raw = actual[p:p+4]
    resolved = payload + p + 4 + int.from_bytes(raw, 'little', signed=True)
    assert resolved == int(rel['resolved'], 16)
    print(f"+{p:03x} ELF type={rel['kind']} {source[p:p+4].hex()} -> {raw.hex()} VA={resolved:x}")
assert set(diff) == fields and len(fields) == 44
print(f'OraclePxs raw differences={len(diff)}/{n} outside fields={len(set(diff)-fields)}')


def split(cap, head, count):
    # Lift of 25a57a1..25a5815 for valid deque states.
    if not count:
        return (0, 0), (0, 0)
    head -= cap if head >= cap else 0
    excess = count - (cap-head)
    end, tail = (cap, excess) if excess > 0 else (head+count, 0)
    return (40*head, 40*end), (0, 40*tail)


def check_order(cap, head, count, slices):
    offsets = [base+16 for a, b in slices for base in range(a, b, 40)]
    if offsets != [40*((head+i) % cap)+16 for i in range(count)]:
        raise ValueError('payload order')


cases = 0
for cap in range(33):
    for head in range(max(1, cap)):
        for count in range(cap+1):
            check_order(cap, head, count, split(cap, head, count))
            cases += 1
print('deque cases', cases, 'cap=5 head=4 count=3 byte ranges', split(5, 4, 3))
for message, check in [
    ('payload order', lambda: check_order(5, 4, 3, split(5, 4, 3)[::-1])),
    ('key mismatch', lambda: key(0x2d18354, b'pxs2', lambda a, n: read(a, n-1)+b'3')),
]:
    try:
        check()
    except ValueError as exc:
        assert str(exc) == message
        print('rejected', message)
    else:
        raise AssertionError(message)
