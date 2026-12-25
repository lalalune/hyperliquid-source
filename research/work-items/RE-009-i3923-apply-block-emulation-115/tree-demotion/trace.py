"""Static #115 small-tree conversion and return to ring lookup."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
for writer, collector in [(0x4dd45c0, 0x5b74f20), (0x4dce8b0, 0x5b9b710)]:
    code = {}
    for start in (writer, collector):
        end = t['bounds'][start]
        pos = start - t['base'] + t['offset']
        body = t['image'][pos:pos + end - start]
        print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
        ins = list(t['md'].disasm(body, start))
        assert sum(i.size for i in ins) == len(body)
        for i in ins:
            code[i.address] = i
            if start == collector or i.address <= writer + 0x189:
                print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
    for address, mnemonic, operands in [
        (writer+0x38, 'cmp', 'rax, 0x20'),
        (writer+0x3c, 'setb', 'dl'),
        (writer+0xc9, 'call', hex(collector)),
        (writer+0x15a, 'mov', 'qword ptr [r14 + 0x10], 0'),
        (writer+0x189, 'call', '0x57f8bb0'),
        (collector+0x13, 'mov', 'r15, qword ptr [rsi + 0x40]'),
        (collector+0x67, 'mov', 'qword ptr [rsp + 8], r15'),
        (collector+0x126, 'call', '0x51e06d0'),
        (collector+0x17a, 'add', 'r13, 0x28'),
        (collector+0x1b1, 'movups', 'xmmword ptr [rbx], xmm0'),
    ]:
        i = code[address]
        assert (i.mnemonic, i.op_str) == (mnemonic, operands), hex(address)

# Compare both full target collectors, including cleanup edges.
import re
import subprocess
rel = subprocess.check_output(['readelf', '-rW', t['target']], text=True)
slots = {int(a,16): int(b,16) for a,b in re.findall(
    r'([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)', rel)}
a, b = 0x5b74f20, 0x5b9b710
def read(va):
    pos = va - t['base'] + t['offset']
    assert t['bounds'][va] == va + 673
    return t['image'][pos:pos+673]

def compare(left, right, log=False):
    calls = 0
    for i,j in zip(t['md'].disasm(left,a), t['md'].disasm(right,b), strict=True):
        assert i.address-a == j.address-b and i.size == j.size
        if i.mnemonic != 'call':
            assert i.bytes == j.bytes
            continue
        assert i.bytes[:-4] == j.bytes[:-4] and i.bytes[:-4] in (b'\xe8', b'\xff\x15')
        x,y = [k.address+k.size+int.from_bytes(k.bytes[-4:], 'little', signed=True)
               for k in (i,j)]
        assert x == y
        calls += 1
        if log:
            edge = f'RELATIVE {x:#x} -> {slots[x]:#x}' if i.size == 6 else f'direct {x:#x}'
            print(hex(i.address),hex(j.address),edge)
    assert calls == 14 and i.address + i.size == a + 673

left,right = read(a),read(b)
compare(left,right,True)
print('target twins raw equal',sum(x == y for x,y in zip(left,right)), 'of 673')
for offset in (0x13,0x35+1,0x127):
    changed = bytearray(right)
    changed[offset] ^= 1
    try:
        compare(left,changed)
    except (AssertionError, ValueError):
        print('rejected altered collector byte',hex(offset))
    else:
        raise RuntimeError('corruption missed')
