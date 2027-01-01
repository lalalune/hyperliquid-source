"""Static ELF VA evidence only. Run with python3 -B from repository root."""
import hashlib
import platform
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
indexed = {(r['start'], r['fde']) for r in header}
bounds = [(r['start'], r['end']) for r in eh_frame_records(image, sections)[1]
          if (r['start'], r['fde']) in indexed]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
import json

if not __debug__:
    raise RuntimeError("enable assertions")
start, end = 0x61572d0, 0x6159c3a
assert bounds.count((start, end)) == 1
body = image[start-delta:end-delta]
print('bridge FDE', hex(start), hex(end), 'file', hex(start-delta), hashlib.sha256(body).hexdigest())
pc = start
for i in md.disasm(body, start):
    assert pc == i.address
    code[pc] = i
    pc += i.size
assert pc == end

# Selected SysV normal-return edges. All other conditional jumps fall through.
common = {0x61577f9, 0x615781a, 0x6157841, 0x61589cb, 0x6157887, 0x61578c7, 0x6158fb0}
paths = {
    0x6158aee: common | {0x6158a50, 0x6158b55, 0x6158ba6},
    0x6158ebf: common | {0x6158a01, 0x6158d4c, 0x6158e23, 0x6158f26, 0x6158f69},
}
seen = set()
for read, taken in paths.items():
    pc = 0x61576e9
    walk = []
    while pc != 0x61596ad:
        assert pc not in walk
        walk.append(pc)
        i = code[pc]
        branch = i.mnemonic.startswith('j')
        if pc in taken:
            assert branch and i.mnemonic != 'jmp'
        pc = int(i.op_str, 16) if pc in taken or i.mnemonic == 'jmp' else pc + i.size
    assert taken <= set(walk)
    assert [a for a in walk if code[a].op_str == '0x6043b50'] == [read]
    assert walk[-1] == 0x61596a8
    print('read', hex(read), 'instructions', len(walk), 'taken conditional', *map(hex, sorted(taken)))
    seen.update(walk)

for pc in sorted(seen):
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

checks = {
    0x61576e9:'call 0x61568f0', 0x61576f0:'jne 0x615748d',
    0x6158a01:'je 0x6158d3e', 0x6159139:'cmp rsi, 0x1387',
    0x6159142:'lea rax, [rbx + 0x148]',
    0x6158ac5:'mov r8, qword ptr [rbx + 0xd0]', 0x6158ad3:'lea r9, [rbx + 0x108]',
    0x6158aee:'call 0x6043b50', 0x6158b10:'mov word ptr [rbx + 0xf8], ax',
    0x6158e98:'mov r8, qword ptr [rbx + 0xd0]', 0x6158ea6:'lea r9, [rbx + 0x108]',
    0x6158ebf:'call 0x6043b50', 0x6158ee1:'mov word ptr [rbx + 0xf8], ax',
    0x61578a9:'cmp byte ptr [rbx + 0xf8], 0', 0x61578b0:'jne 0x6158c70',
    0x61578b6:'mov rax, qword ptr [rbx + 0x110]', 0x61578c0:'cmp qword ptr [rbx + 0xd0], rax',
    0x61578c7:'je 0x6158f90', 0x6158f90:'mov rax, qword ptr [rbx + 0x10]',
    0x6158f94:'cmp byte ptr [rax + 0x34], 0', 0x6158f98:'je 0x6159202',
    0x6158f9e:'cmp byte ptr [rbx + 0x44], 0', 0x6158fa2:'mov rcx, qword ptr [rbx + 0xc8]',
    0x6158fa9:'mov rdx, qword ptr [rbx + 0x108]', 0x6158fb0:'jne 0x6159690',
    0x615969a:'movsx esi, byte ptr [rax + 0x30]', 0x61596a8:'call 0x61537c0'
}
assert checks.keys() <= seen
for pc, expected in checks.items():
    raw = bytearray(code[pc].bytes)
    def matches():
        i = next(md.disasm(raw, pc), None)
        return i is not None and i.mnemonic+' '+i.op_str == expected
    assert matches()
    raw[-1] ^= 1
    assert not matches()
    print('rejected', hex(pc), raw.hex())
print(json.dumps(dict(paths=len(paths), instructions=len(seen), mutations_rejected=len(checks)), sort_keys=True))
