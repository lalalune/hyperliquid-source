"""Static ELF VA evidence only. Run with python3 -B from repository root."""
import hashlib
import platform
import re
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, 'tools')
from elf_index import unwind_index
from fde_extents import eh_frame_records

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Path('artifacts/node/115/hl-node').read_bytes()
if hashlib.sha256(image).hexdigest() != digest:
    raise ValueError('wrong node')
print('RE-002 #115', digest, 'Python', platform.python_version(), 'Capstone', capstone.__version__)
sections, header = unwind_index(image)
text = next(s for s in sections if s['name'] == '.text')
delta = text['address'] - text['offset']
lo = text['offset']
hi = lo + text['size']
indexed = {(r['start'], r['fde']) for r in header}
bounds = [(r['start'], r['end']) for r in eh_frame_records(image, sections)[1]
          if (r['start'], r['fde']) in indexed]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
for start, end in [(0x61537c0, 0x6155d08), (0x616bca0, 0x616bd51),
                   (0x61db650, 0x61db93a), (0x61d7dc0, 0x61d8095),
                   (0x61d8510, 0x61d8a53)]:
    assert bounds.count((start, end)) == 1 and lo <= start-delta < end-delta <= hi
    body = image[start-delta:end-delta]
    print('indexed FDE', hex(start), hex(end), 'offset', hex(start-delta),
          len(body), hashlib.sha256(body).hexdigest())
    ins = list(md.disasm(body, start))
    assert ins[-1].address + ins[-1].size == end
    code.update((i.address, i) for i in ins)

sites = [m.start()+delta for m in re.compile(b'[\xe8\xe9]').finditer(image, lo, hi-4)
         if m.start()+delta+5+struct.unpack_from('<i', image, m.start()+1)[0] == 0x616bca0]
assert sites == [0x6153860]
print('text rel32 E8/E9 candidates to 0x616bca0', list(map(hex, sites)))
for a, b in [(0x61537c0, 0x6153879), (0x6154b80, 0x6154b97),
             (0x616bca0, 0x616bcb8), (0x616bce0, 0x616bd13),
             (0x61db650, 0x61db65a), (0x61db6c0, 0x61db6e0),
             (0x61db8c0, 0x61db8d4)]:
    while a < b:
        i = code[a]
        print(hex(a), i.bytes.hex(), (i.mnemonic + ' ' + i.op_str).rstrip())
        a += i.size
    assert a == b

def check(ins):
    for va, expected in {
        0x6153850: 'lea rdx, [r12 + 1]', 0x6153855: 'mov rsi, rbx',
        0x6153858: 'mov ebp, dword ptr [rbx + r12 + 1]',
        0x6153860: 'call 0x616bca0', 0x6153867: 'cmp eax, ebp',
        0x616bce0: 'cmp dil, 4', 0x616bcee: 'je 0x616bd0c',
        0x616bcf0: 'lea rsi, [rdx - 1]', 0x616bcf7: 'call 0x61db650',
        0x616bcff: 'movzx eax, byte ptr [rbp + rbx - 1]',
        0x616bd04: 'imul eax, eax, 0x6b9083d9', 0x616bd0a: 'xor eax, edx',
        0x61db654: 'cmp rsi, 0x10', 0x61db658: 'ja 0x61db6c0',
        0x61db6c0: 'cmp rsi, 0x80', 0x61db6c7: 'jbe 0x61db6e0',
        0x61db6c9: 'cmp rsi, 0xf0', 0x61db6d0: 'jbe 0x61db8c0',
        0x61db6d6: 'jmp 0x61d8510', 0x61db8cf: 'jmp 0x61d7dc0',
    }.items():
        i = ins[va]
        if i.mnemonic + ' ' + i.op_str != expected:
            raise ValueError(hex(va))

check(code)
for va, index in [(0x6153850, -1), (0x6153858, -1), (0x616bcf0, -1),
                  (0x616bcf7, 1), (0x61db6c9, 3)]:
    raw = bytearray(code[va].bytes)
    raw[index] ^= 1
    changed = next(md.disasm(bytes(raw), va))
    try:
        check({**code, va: changed})
    except ValueError as exc:
        assert str(exc) == hex(va)
        print('rejected', hex(va), raw.hex(), changed.mnemonic, changed.op_str)
    else:
        raise AssertionError(hex(va))
