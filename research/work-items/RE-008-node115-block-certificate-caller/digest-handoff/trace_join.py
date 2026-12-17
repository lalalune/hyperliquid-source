"""Static ELF VA checks and independent expected-output binding."""
import re
import struct
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "timeout-size"))
from trace import inspect, ops, v

for start in (0x5823db0, 0x57e8d40, 0x5b3df10):
    inspect(start, None)
for address, text in {
    0x5823fa6: 'call 0x5967060',
    0x5824065: 'mov rax, qword ptr [r14 + 0x10]',
    0x5824069: 'mov qword ptr [rbx + 0x18], rax',
    0x57e8da3: 'call 0x5823db0',
    0x57e8e40: 'mov r13, qword ptr [rsp + 0x168]',
    0x57e8e6c: 'mov qword ptr [rsp + 0x50], r13',
    0x57e8e7b: 'mov edx, 2',
    0x57e8e80: 'call 0x5b3df10',
    0x5b3df40: 'add rsi, qword ptr [r14 + rax + 0x10]',
    0x5b3e050: 'mov rbp, qword ptr [r14 + r15 + 0x10]',
    0x57e8f11: 'mov rdx, qword ptr [rsp + 0x68]',
}.items():
    i = ops[address]
    assert i.mnemonic + ' ' + i.op_str == text, hex(address)
for entry in (0x57e8e06,0x57e8e0e,0x57e8e20,0x57e8e33):
    assert ops[entry].op_str == 'r13d, r13d' and ops[entry].mnemonic == 'xor'
base = 0x57e8dfd + ops[0x57e8df6].disp
raw = v.read(base, 36)
print(hex(base), raw.hex())
targets = [base+x for x in struct.unpack('<9i', raw)]
print('tags', *map(hex, targets))
assert targets == [0x57e8e00+x for x in (6,6,6,27,6,51,6,14,64)]
domain = v.read(0x936313,29)
print(domain.hex())
assert domain == b'Hyperliquid Consensus Payload'
rows = subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True)
for pc, dest in [(0x57e8f1e,'5cda910'),(0x57e8f4a,'5cdad40'),(0x5b3e02d,'memcpy@GLIBC_2.14')]:
    op = ops[pc]
    slot = pc + op.size + op.disp
    row = next(x for x in rows.splitlines() if x.startswith(f'{slot:016x} '))
    print(row)
    assert dest in row.split()
cases = re.findall(r'(\d+),\s+"([a-f0-9]{64})"',Path('src/node115-certificate-caller/tests/handoff.rs').read_text())
assert len(cases) == 9 and cases == [tuple(x.split()) for x in Path('work/i3926-expected').read_text().splitlines()]
print('9 independent vectors bound')
