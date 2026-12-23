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
for start, end in [(0x60e7200, 0x60e7844), (0x616bd60, 0x616beac)]:
    assert bounds.count((start, end)) == 1 and lo <= start-delta < end-delta <= hi
    body = image[start-delta:end-delta]
    print('FDE', hex(start), hex(end), 'file', hex(start-delta), hashlib.sha256(body).hexdigest())
    pc = start
    for i in md.disasm(body, start):
        assert i.address == pc
        code[pc] = i
        pc += i.size
    assert pc == end

sites = [m.start()+delta for m in re.compile(b'[\xe8\xe9]').finditer(image, lo, hi-4)
         if m.start()+delta+5+struct.unpack_from('<i', image, m.start()+1)[0] == 0x616bd60]
assert sites == [0x60e7325]
print('text E8/E9 candidates to 0x616bd60', list(map(hex, sites)))

def render(i):
    return (i.mnemonic + ' ' + i.op_str).rstrip()

# Select normal returns, optional callbacks skipped, type 4.
def path(start, stop, taken):
    pc = start
    while pc != stop:
        i = code[pc]
        print(hex(pc), i.bytes.hex(), render(i))
        if pc in taken:
            assert i.mnemonic.startswith('j') and int(i.op_str, 16) == taken[pc] > pc
            pc = taken[pc]
        else:
            pc += i.size

path(0x60e7200, 0x60e739d, {0x60e726f: 0x60e72a0, 0x60e7303: 0x60e730a,
                             0x60e7331: 0x60e7360})
path(0x616bd60, 0x616be11, {0x616bd80: 0x616bde8})

expected = {
    0x60e7212: 'mov r12d, edx', 0x60e7216: 'mov rbp, rsi',
    0x60e72bf: 'mov rdx, rbp', 0x60e72eb: 'call 0x6054680',
    0x60e730a: 'mov rdx, qword ptr [rbp + 8]', 0x60e730e: 'mov rsi, qword ptr [rbp]',
    0x60e7312: 'movsx ecx, r12b', 0x60e7316: 'mov byte ptr [rsp + 0x83], r12b',
    0x60e731e: 'movsx edi, byte ptr [rbx + 0x580]', 0x60e7325: 'call 0x616bd60',
    0x60e732a: 'mov r12d, eax', 0x60e7367: 'mov dword ptr [rsp + 0x84], r12d',
    0x60e7376: 'lea rax, [rsp + 0x83]', 0x60e738a: 'mov qword ptr [rsp + 0x30], rax',
    0x60e738f: 'mov qword ptr [rsp + 0x38], 5', 0x60e7398: 'call 0x6054680',
    0x616bd72: 'mov byte ptr [rsp + 0xc], cl', 0x616bde8: 'cmp dil, 4',
    0x616bdf1: 'mov rsi, rdx', 0x616bdf4: 'call 0x61db650',
    0x616bdf9: 'movzx ebx, byte ptr [rsp + 0xc]',
    0x616be02: 'imul ebx, ebx, 0x6b9083d9', 0x616be08: 'xor ebx, eax',
    0x616be0a: 'mov eax, ebx',
}
def mismatches(ins):
    return [pc for pc, want in expected.items() if render(ins[pc]) != want]

assert not mismatches(code)
for pc, index in [(0x60e730a, -1), (0x60e731e, 3), (0x60e7367, 4),
                  (0x60e738f, -4), (0x616bdf1, -1), (0x616bdf4, 1), (0x616be02, 2)]:
    raw = bytearray(code[pc].bytes)
    raw[index] ^= 1
    changed = next(md.disasm(bytes(raw), pc))
    assert mismatches({**code, pc: changed}) == [pc]
    print('rejected', hex(pc), raw.hex(), render(changed))
