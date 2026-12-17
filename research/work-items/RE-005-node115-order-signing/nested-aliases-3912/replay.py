"""RE-005 #3912. Check the remaining three nested order aliases in the #115 ELF."""
from hashlib import sha256
from pathlib import Path
import sys

import capstone

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(root / 'tools'))
from fde_extents import fde_extents, sections

if not __debug__:
    raise RuntimeError('enable assertions')
image = (root / 'artifacts/node/115/hl-node').read_bytes()
digest = sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 #115', digest, 'Capstone', capstone.__version__)
areas = {s['name']: s for s in sections(image)}
begin, end = 0x205bdd0, 0x205e2a2
fde, = (f for f in fde_extents(image)[1] if f['start'] == begin)
assert fde['end'] == end and fde['section'] == '.text'


def read(va, n, area='.text'):
    s = areas[area]
    delta = va - s['address']
    assert 0 <= delta <= s['size'] - n
    pos = s['offset'] + delta
    return image[pos:pos+n]


def target(base, index, expected):
    word = read(base + index*4, 4, '.rodata')
    destination = base + int.from_bytes(word, 'little', signed=True)
    print(f'{base:x}[{index}] {word.hex()} -> {destination:x}')
    assert destination == expected


code = read(begin, end - begin)
print(f"FDE {fde['fde']:x} [{begin:x},{end:x})", sha256(code).hexdigest())
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {i.address: i for i in cs.disasm(code, begin)}
assert sum(i.size for i in ins.values()) == len(code)
for va in (0x20bec59, 0x20c9e24, 0x21f200d):
    op = read(va, 5)
    assert op[0] == 0xe8 and va + 5 + int.from_bytes(op[1:], 'little', signed=True) == begin
    print(f'{va:x} {op.hex()} call {begin:x}')


def show(a, b):
    while a < b:
        i = ins[a]
        print(f'{a:x} {i.bytes.hex():<21} {i.mnemonic} {i.op_str}')
        a += i.size
    assert a == b


target(0x5dd1fc, 14, 0x205c163)
target(0x5dd238, 0, 0x205c180)
for a, b in [(0x205c119, 0x205c134), (0x205c163, 0x205c1a0),
             (0x205c208, 0x205c21e), (0x205c3bb, 0x205c3f5)]:
    show(a, b)

# Single-letter destination, long key comparison, shared slot, duplicate diagnostic.
for tag, key, word, short, start, slot, duplicate in [
        (4, 'r', 'reduceOnly', 0x205c914, 0x205c258, 0x205c48a, 0x205d8d8),
        (5, 't', 'orderType', 0x205c8ff, 0x205c33b, 0x205c704, 0x205d93d),
        (6, 'c', 'cloid', 0x205c906, 0x205c208, 0x205c7d8, 0x205d9a2)]:
    target(0x5dd260, ord(key) - ord('a'), short)
    target(0x5dd238, len(word) - 1, start)
    target(0x5dd2b0, tag, slot)
    assert ins[short].bytes == bytes([0xb0, tag])
    assert ins[short + 2].op_str == '0x205c3bd'
    show(short, short + 7)
    # Length five compares the first byte in eax and branches to the suffix.
    if key == 'c':
        assert ins[0x205c215].op_str == 'eax, 0x63' and ins[0x205c218].op_str == '0x205c37d'
        start = 0x205c37d
    at = start
    for j in range(int(key == 'c'), len(word)):
        if j == len(word) - 1:
            assert ins[at].bytes == bytes([0xb0, tag])
            at += 2
        cmp = ins[at]
        address = b'\x41\x80\x7f' + bytes([j]) if j else b'\x41\x80\x3f'
        assert cmp.bytes == address + bytes([ord(word[j])])
        at += cmp.size
        assert ins[at].mnemonic == 'jne' and ins[at].op_str == '0x205c3bb'
        at += ins[at].size
    assert ins[at].mnemonic == 'jmp' and ins[at].op_str == '0x205c3bd'
    show(start, at + ins[at].size)
    assert ins[slot+8].mnemonic == 'jne' and ins[slot+8].op_str == hex(duplicate)
    show(slot, slot + 14)
    for delta, value in [(16, key.encode()), (59, b'\x11duplicate field `\xc0\x01`\0')]:
        i = ins[duplicate+delta]
        assert i.mnemonic == 'lea'
        va = i.address + i.size + int.from_bytes(i.bytes[-4:], 'little', signed=True)
        assert read(va, len(value), '.rodata') == value
        print(f'{i.address:x} {i.bytes.hex()} -> {va:x} {value.hex()}')
    print(key, word, 'field', tag)

for a, b in [(0x205c4cf, 0x205c4e3), (0x205c753, 0x205c771), (0x205c827, 0x205c856),
             (0x205ce2f, 0x205ce5d), (0x205d08c, 0x205d099), (0x205d0da, 0x205d0e7),
             (0x205d10d, 0x205d129)]:
    show(a, b)
