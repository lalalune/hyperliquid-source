"""Check #115 ring write edges and relocation-backed growth."""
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
edges = {0x5a03fb8: 0x4dd45c0, 0x5a04708: 0x4dce8b0,
         0x4dd4749: 0x57f8bb0, 0x4dcea39: 0x57f8bb0,
         0x4dd4837: 0x57ed830, 0x4dceb27: 0x57ebe60}
indirect = {0x57ed859: 0x57fdec0, 0x57ebe89: 0x57fefc0,
            0x57fdecb: 0x5962770, 0x57fefcb: 0x5962770}
code = {}
for start in (0x5a03fa0, 0x5a046f0, *sorted(set(edges.values()) | set(indirect.values()))):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    body = t['image'][pos:pos + end - start]
    print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
    ins = list(t['md'].disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        a = i.address
        code[a] = i
        if start in (0x5a03fa0, 0x5a046f0) and a >= start + 48:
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
for a, op in [(0x4dd4758, 'rsi, 0x40'), (0x4dcea48, 'rsi, 0x40'),
              (0x5962785, 'r14d, 4'), (0x596279c, 'r9d, 0x28')]:
    assert code[a].op_str == op
