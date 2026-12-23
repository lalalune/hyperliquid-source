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
import json

if not __debug__:
    raise RuntimeError("enable assertions")
source = Path('research/work-items/RE-002-node115-rocksdb-snappy-source-link')
report = json.loads((source/'linked-comparison.json').read_bytes())
linked = (source/'linked-code.bin').read_bytes()
assert report['target_sha256'] == digest and hashlib.sha256(linked).hexdigest() == report['code_sha256']
rows = {r['start']: r for r in report['records']}
for start in (0x6168780, 0x61568f0, 0x618adf0):
    r = rows[start]
    end, off = r['end'], r['offset']
    assert bounds.count((start, end)) == 1 and (start, r['fde']) in indexed
    body = image[start-delta:end-delta]
    assert body == linked[off:off+len(body)] and hashlib.sha256(body).hexdigest() == r['sha256']
    print(r['id'], hex(end), 'file', hex(start-delta), r['sha256'], r['builds'][0]['symbol'])
    print('before relocation', r['before_raw_equal_bytes'], 'after', len(body), '/', len(body))
    pc = start
    for i in md.disasm(body, start):
        assert pc == i.address
        code[pc] = i
        pc += i.size
    assert pc == end

sites = [m.start()+delta for m in re.compile(b'[\xe8\xe9]').finditer(image, lo, hi-4)
         if m.start()+delta+5+struct.unpack_from('<i', image, m.start()+1)[0] == 0x61537c0]
assert sites == [0x61198f4, 0x6156b40, 0x6159035, 0x61596a8, 0x615a59a, 0x615a66c, 0x6189947, 0x618a404]
print('text rel32 candidates to verifier', *map(hex, sites))
for a,b in [(0x6168780,0x61687da),(0x61687f3,0x61687ff),(0x6168ee1,0x6168f5a),
            (0x6169240,0x616924a),(0x61568f0,0x6156a88),(0x6156a88,0x6156be5)]:
    pc = a
    while pc < b:
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str or '-')
        pc += i.size
    assert pc == b

# Flip the last operand byte and require the decoded operation to differ.
checks = {
    0x6168f2d:'lea rdx, [rdx + rax - 0x35]', 0x6168f3a:'mov dword ptr [rbp + 0x30], ecx',
    0x6168f3d:'cmp cl, 4', 0x6169240:'mov ecx, 5', 0x6168f00:'mov byte ptr [rbp + 0x34], cl',
    0x6156968:'mov r8, qword ptr [rbx + 0xd0]', 0x615697b:'call 0x618adf0',
    0x6156a88:'mov rdx, qword ptr [rsp + 8]', 0x6156ac9:'mov rcx, qword ptr [rbx + 0xc8]',
    0x6156ad0:'mov rsi, qword ptr [rbx + 0x10]', 0x6156af4:'movzx eax, byte ptr [rsi + 0x34]',
    0x6156afa:'je 0x6156b06', 0x6156afc:'cmp byte ptr [rbx + 0x44], 0',
    0x6156b00:'jne 0x6156b28', 0x6156b32:'movsx esi, byte ptr [rsi + 0x30]',
    0x6156b40:'call 0x61537c0', 0x6156b02:'movzx eax, byte ptr [rdx + rcx]',
}
for pc, expected in checks.items():
    raw = bytearray(code[pc].bytes)
    def matches():
        i = next(md.disasm(raw, pc), None)
        return i is not None and i.mnemonic+' '+i.op_str == expected
    assert matches()
    raw[-1] ^= 1
    assert not matches()
    print('rejected', hex(pc), raw.hex())
print(json.dumps(dict(operands=len(checks), mutations_rejected=len(checks), linked_matches=3)))
