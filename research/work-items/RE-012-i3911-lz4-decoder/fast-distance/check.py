"""RE-012 #3911. Static branches, error argument and Display table."""
import runpy
import sys
from pathlib import Path
from collections import Counter

base = runpy.run_path(str(Path(__file__).resolve().parents[1]/'match-sink/check.py'))
image, ops, md = (base[k] for k in ('image', 'ops', 'md'))
assert image.slots[0x64e7790] == 0x477f8c0


def rip(i):
    return i.address + i.size + i.operands[1].mem.disp


assert ops[0x47800ab].op_str == 'qword ptr [rsp + 0x40], r14'
assert ops[0x47800ba].op_str == 'rax, [rsp + 0x40]'
assert ops[0x47800bf].op_str == 'qword ptr [rsp + 0x88], rax'
slot = rip(ops[0x47800c7])
fmt = image.slots[slot]
assert (slot, fmt) == (0x64eaff0, 0x4753c10)
assert ops[0x47800ce].op_str == 'qword ptr [rsp + 0x90], rax'
assert ops[0x47800d6].op_str == 'rdi, [rsp + 0x88]'
assert ops[0x47800de].operands[0].imm == 0x477e770
frame = image.frame(fmt)
assert frame['range'] == 208
body = image.read(fmt, frame['range'])
print('formatter', hex(slot), hex(fmt), frame['bytes'], base['m']['sha'](body))
ops.update((i.address, i) for i in md.disasm(body, fmt))
table = rip(ops[fmt+3])
assert table == 0x7dfbd4
assert ops[fmt+10].op_str == 'rax, dword ptr [rcx + rax*4]'
assert ops[fmt+14].op_str == 'rax, rcx'
assert ops[fmt+17].mnemonic == 'jmp'
labels = {b'0 is not a valid match offset': 'zero',
          b'the offset to copy is not contained in the decompressed buffer': 'history'}


def display(tag):
    cell = table+4*tag
    raw = image.read(cell, 4)
    arm = table+int.from_bytes(raw, 'little', signed=True)
    assert fmt <= arm < fmt+len(body)
    lea, size, jump = (ops[arm+k] for k in (11, 18, 23))
    assert lea.mnemonic == 'lea' and size.mnemonic == 'mov'
    assert jump.mnemonic == 'jmp' and jump.op_str == 'rax'
    ptr = rip(lea)
    data = image.read(ptr, size.operands[1].imm)
    print(tag, hex(cell), raw.hex(), hex(arm), hex(ptr), len(data), data.hex())
    return labels[data]


names = {tag: display(tag) for tag in (3, 4)}
assert ops[0x477fa63].op_str == 'esi, word ptr [rcx + rsi]'
assert ops[0x477fa67].op_str == 'rsi, rsi'
assert ops[0x477fa70].op_str == 'rbp, rcx'
assert ops[0x477fa73].op_str == 'rdi, rbp'
assert ops[0x477fa76].op_str == 'rdi, rsi'
assert ops[0x477fa6a].mnemonic == 'je' and ops[0x477fa79].mnemonic == 'jb'
zero = ops[0x477fa6a].operands[0].imm
history = ops[0x477fa79].operands[0].imm
assert (zero, history) == (0x477ff5e, 0x477ff4f)
tags = {}
for path, start, end in [('zero', zero+6, zero+16), ('history', history, history+10)]:
    assert ops[start].mnemonic == 'mov' and ops[start].op_str.startswith('r14d, ')
    assert ops[end].mnemonic == 'jmp' and ops[end].operands[0].imm == 0x4780096
    tags[path] = ops[start].operands[1].imm


def cases(swap=False, big=False, inclusive=False):
    for width in range(5, 15):
        for distance in [0, 4, width, width+1, 256, 65535]:
            block = (bytes([width << 4])+bytes(range(width))+distance.to_bytes(2, 'little')
                     + bytes([224])+bytes(range(200, 214)))
            assert len(block) > 18 and block[0] < 240 and not block[0] & 15
            pos = block[0] >> 4
            d = int.from_bytes(block[pos+1:pos+3], 'big' if big else 'little')
            if d == 0 or d > pos or (inclusive and d == pos):
                tag = tags['zero' if d == 0 else 'history']
                outcome = names[7-tag if swap else tag]
            else:
                assert big or d >= 4
                outcome = 'ok'
            yield f'case {width} {distance} {outcome}\n'


rows = list(cases())
assert ''.join(rows).encode() == Path(sys.argv[1]).read_bytes()
print(len(rows), sorted(Counter(row.split()[-1] for row in rows).items()))
for fault in ['swap', 'big', 'inclusive']:
    changed = sum(a != b for a, b in zip(rows, cases(**{fault: True}), strict=True))
    assert changed
    print('rejected', fault, changed)
for lo, hi in [(0x477fa50, 0x477fa93), (history, 0x477ff73),
               (0x4780096, 0x47800e3), (fmt, fmt+19), (fmt+108, fmt+133),
               (fmt+158, fmt+183)]:
    for pc in sorted(k for k in ops if lo <= k < hi):
        i = ops[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
