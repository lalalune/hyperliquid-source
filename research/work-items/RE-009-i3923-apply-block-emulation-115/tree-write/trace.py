"""Trace both tree writes through the common insertion body."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
edges = {0x5a03fb8: 0x4dd45c0, 0x5a04708: 0x4dce8b0,
         0x4dd49ba: 0x51f32f0, 0x4dcecaa: 0x51eff10,
         0x51f3338: 0x4c5f1b0, 0x51eff58: 0x4c5f1b0}
code = {}
for start in (0x5a03fa0, 0x5a046f0, *sorted(set(edges.values()))):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    body = t['image'][pos:pos + end - start]
    print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
    ins = list(t['md'].disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        a = i.address
        code[a] = i
        if (start == 0x4c5f1b0 or start in (0x51f32f0, 0x51eff10)
                or a < start + 48 or 0x310 <= a - start < 0x438):
            print(f'{a:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
for a, dest in edges.items():
    assert (code[a].mnemonic, code[a].op_str) == ('call', hex(dest))
for a, op in [(0x4c5f1d5, 'rbx, 0xb'), (0x4c5f301, 'ebx, 6'),
              (0x4c5f563, 'r11, 0xb'), (0x4c5f9c7, 'qword ptr [rbx + 8], rax')]:
    assert code[a].op_str == op
