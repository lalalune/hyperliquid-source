"""Check #115 ring promotion through bulk collection and right repair."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
import subprocess
import re

rel = subprocess.check_output(['readelf', '-rW', t['target']], text=True)
slots = {int(a, 16): int(b, 16) for a, b in re.findall(
    r'([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)', rel)}
edges = {0x4dd47a1: 0x515aa50, 0x4dcea91: 0x5164ac0,
         0x515aa7c: 0x5b72b30, 0x5164aec: 0x5b72b30,
         0x515ab26: 0x4cc3740, 0x5164b96: 0x4cc3740,
         0x4cc3d44: 0x4c90040, 0x4f42c8e: 0x4f735b0,
         0x4f3ab1e: 0x4f81f40}
indirect = {0x515abbb: 0x4f42bf0, 0x5164c2b: 0x4f3aa80}
code = {}
for start in (0x4dd45c0, 0x4dce8b0, *sorted(set(edges.values()) | set(indirect.values()))):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    body = t['image'][pos:pos + end - start]
    print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
    ins = list(t['md'].disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        a = i.address
        code[a] = i
        if start in (0x4dd45c0, 0x4dce8b0) and not 0x180 <= a - start < 0x330:
            continue
        print(f'{a:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
for a, dest in edges.items():
    assert (code[a].mnemonic, code[a].op_str) == ('call', hex(dest))
for a, dest in indirect.items():
    i = code[a]
    assert i.bytes[:2] == b'\xff\x15'
    slot = a + i.size + int.from_bytes(i.bytes[2:], 'little', signed=True)
    assert slots[slot] == dest
    print('RELATIVE', hex(a), hex(slot), hex(dest))
for a, op in [(0x4cc3a15, 'rax, 0xb'), (0x4cc3d33, 'rax, 5'),
              (0x4cc3d3e, 'rsi, rax'), (0x4c9007b, 'r13, rsi')]:
    assert code[a].op_str == op
