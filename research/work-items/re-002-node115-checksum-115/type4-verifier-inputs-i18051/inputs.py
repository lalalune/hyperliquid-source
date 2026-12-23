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
sites = [m.start()+delta for m in re.compile(b'[\xe8\xe9]').finditer(image, lo, hi-4)
         if m.start()+delta+5+struct.unpack_from('<i', image, m.start()+1)[0] == 0x61537c0]
# Start at the final length load and take the indicated verifier edge.
paths = {
    0x61198f4: (0x61198c9, set(), '[rdi + 8]'),
    0x6156b40: (0x6156ac9, {0x6156b00}, '[rbx + 0xc8]'),
    0x6159035: (0x61588c0, {0x61588ce}, '[rbx + 0xc8]'),
    0x61596a8: (0x6158fa2, {0x6158fb0}, '[rbx + 0xc8]'),
    0x615a59a: (0x615a2d5, {0x615a30c}, '[rbx + 0xc8]'),
    0x615a66c: (0x615a3df, {0x615a3ed}, '[rbx + 0xc8]'),
    0x6189947: (0x618992c, set(), '[rbp - 0x1bb0]'),
    0x618a404: (0x618a3f2, set(), '[rbp - 0x1bb0]'),
}
assert sites == list(paths)
md.detail = True
for a,b in bounds:
    if a != 0x60351c0 and not any(a <= c < b for c in sites):
        continue
    raw = image[a-delta:b-delta]
    print('FDE', hex(a), hex(b), 'file', hex(a-delta), hashlib.sha256(raw).hexdigest())
    if a in (0x60351c0, 0x6186e30):
        r = rows[a]
        assert r['end'] == b and (a,r['fde']) in indexed
        assert linked[r['offset']:r['offset']+len(raw)] == raw
        print(r['builds'][0]['symbol'], 'before', r['before_raw_equal_bytes'], 'placed',len(raw))
    pc = a
    for i in md.disasm(raw,a):
        assert pc == i.address
        code[pc] = i
        pc += i.size
    assert pc == b

seen = set()
def walk(pc, last, taken):
    visited = set()
    while True:
        assert pc not in visited
        visited.add(pc)
        seen.add(pc)
        i = code[pc]
        if pc == last:
            break
        if pc in taken:
            assert i.mnemonic == 'jne' or i.mnemonic == 'je'
            pc = int(i.op_str,16)
        else:
            assert i.mnemonic not in ('jmp','ret')
            pc += i.size
    assert taken <= visited
    return visited

checks = {}
for site,(first,taken,src) in paths.items():
    checks[first] = 'mov rcx, qword ptr '+src
    checks[site] = 'call 0x61537c0'
    for pc in walk(first,site,taken) - {first,site}:
        i = code[pc]
        assert i.mnemonic != 'call'
        assert not {'rcx','ecx','cx','ch','cl'}.intersection(i.reg_name(x) for x in i.regs_access()[1])
    print('length',hex(first),src,'to',hex(site),'taken',*map(hex,taken))
walk(0x6157650,0x61588c0,{0x615767c,0x61576a7})
walk(0x615a3c8,0x615a3df,set())
walk(0x6187242,0x618724c,set())
walk(0x6189908,0x618992c,set())
walk(0x618a3eb,0x618a3f2,set())
walk(0x61198b4,0x61198c9,set())
checks.update({
    0x6157672:'mov r8, qword ptr [rbx + 0xd0]', 0x615768a:'lea r9, [rbx + 0x108]',
    0x615769c:'call 0x60351c0',0x61576a7:'jne 0x61588b0',
    0x61588c7:'mov rax, qword ptr [rbx + 0x108]',0x6159028:'mov rdx, rax',
    0x6159024:'movsx esi, byte ptr [rdx + 0x30]',
    0x615a2f9:'mov qword ptr [rbx + 0x110], rcx',0x615a58c:'movsx esi, byte ptr [rsi + 0x30]',
    0x615a65b:'movsx esi, byte ptr [rdx + 0x30]',0x615a65f:'mov rdx, rax',
    0x618724c:'mov qword ptr [rbp - 0x1bb0], rax',
})
for pc in sorted(seen):
    i = code[pc]
    print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
for pc,expected in checks.items():
    assert pc in seen
    i = code[pc]
    assert i.mnemonic+' '+i.op_str == expected
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    alt = next(md.disasm(bad,pc),None)
    assert not alt or alt.mnemonic+' '+alt.op_str != expected
    print('rejected',hex(pc),bad.hex())
print(json.dumps(dict(rel32_candidates=len(sites),verified_calls=len(paths),mutations_rejected=len(checks))))
