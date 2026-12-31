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
readers = (0x6100110, 0x6100470, 0x61007d0, 0x6100b80)
for start in (*readers, 0x60fecc0, 0x61568f0):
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

def show(a, b):
    while a < b:
        i = code[a]
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str or '-')
        a += i.size
    assert a == b

checks = {
    0x60fecec:'mov rax, qword ptr [rsi + 0x2c]',
    0x60fecf4:'mov qword ptr [rdi + 0x2c], rax',
    0x61572e4:'mov rbx, rsi', 0x6157318:'cmp qword ptr [rbx + 8], 0',
    0x615731d:'je 0x61576d9', 0x61576d9:'cmp byte ptr [rbx + 0x14d0], 0',
    0x61576e6:'mov rdi, rbx', 0x61576e9:'call 0x61568f0',
    0x6156968:'mov r8, qword ptr [rbx + 0xd0]',
    0x6156ac9:'mov rcx, qword ptr [rbx + 0xc8]',
    0x6156ad0:'mov rsi, qword ptr [rbx + 0x10]',
    0x6156b32:'movsx esi, byte ptr [rsi + 0x30]', 0x6156b40:'call 0x61537c0'
}
for base in readers:
    shift = base - readers[0]
    call = 0x61003d8 + shift
    show(base, 0x610031b + shift)
    show(call, call+5)
    for pc, instruction in {
        0x6100150:'mov rbp, rcx', 0x6100158:'mov r15, rdx',
        0x6100169:'mov rsi, r8', 0x6100186:'mov r12, r9',
        0x61001d9:'lea rdi, [rsp + 0x88]', 0x61001f2:'mov qword ptr [rsp + 0x78], r15',
        0x61001f7:'mov qword ptr [rsp + 0x80], rbp', 0x6100204:'call 0x60fecc0',
        0x610020e:'movzx edx, byte ptr [rbp + 0x34]', 0x6100217:'lea rbp, [rsp + 0x70]',
        0x610022b:'mov rsi, rbp', 0x610024c:'mov rax, qword ptr [r12 + 8]',
        0x6100251:'mov qword ptr [rsp + 0x118], r12', 0x6100259:'add rdx, rax',
        0x610025c:'movq xmm0, rax', 0x610026f:'movq xmm1, rdx',
        0x610027d:'punpcklqdq xmm0, xmm1', 0x6100289:'movups xmmword ptr [rsp + 0x138], xmm0',
        0x61002dd:'mov byte ptr [rsp + 0x1540], 0', 0x6100312:'test r15, r15',
        0x6100315:f'je {call:#x}', 0x61003d8:'call 0x61572d0'
    }.items():
        checks[pc+shift] = instruction
show(0x60fecc0,0x60fecf8)
show(0x61572d0,0x6157323)
show(0x61576d9,0x61576f0)
show(0x6156950,0x6156980)
show(0x6156ac9,0x6156b45)
for pc, expected in checks.items():
    raw = bytearray(code[pc].bytes)
    def matches():
        i = next(md.disasm(raw, pc), None)
        return i is not None and i.mnemonic+' '+i.op_str == expected
    assert matches()
    raw[-1] ^= 1
    assert not matches()
    print('rejected', hex(pc), raw.hex())
print(json.dumps(dict(operands=len(checks), mutations_rejected=len(checks), linked_matches=6, readers=4), sort_keys=True))
