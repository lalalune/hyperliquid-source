"""Static publication and reverse cursor calls around the common tree split."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    w = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tree-write' / 'trace.py'))
t = w['t']
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
for a, step, split in [(0x5a03fa0, 0x4e2a530, 0x4de5ad0),
                       (0x5a046f0, 0x4e2a4e0, 0x4de4a60)]:
    end = t['bounds'][a]
    pos = a - t['base'] + t['offset']
    body = t['image'][pos:pos+end-a]
    print('FDE', hex(a), hex(end), t['hashlib'].sha256(body).hexdigest())
    ins = list(t['md'].disasm(body, a))
    calls = [i.op_str for i in ins if i.mnemonic == 'call']
    assert calls.count(hex(step)) == 43 and calls.count('0x514dc20') == 7
    assert calls.count(hex(split)) == 1
    for i in ins:
        if i.address < a+80 or i.mnemonic == 'call' or i.address >= a+0x67d:
            print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
for a in (0x4de4ab7, 0x4de5b22, 0x4ca3dad, 0x4ca412a, 0x4ca412d,
          0x4ca4159, 0x4ca4170, 0x4ca4190, 0x4ca419a, 0x4ca449b):
    i = t['decoded'][a]
    print(f'{a:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
for a in (0x4e2a4e0, 0x4e2a530, 0x514dc20):
    end = t['bounds'][a]
    pos = a - t['base'] + t['offset']
    body = t['image'][pos:pos+end-a]
    print('FDE', hex(a), hex(end), t['hashlib'].sha256(body).hexdigest())
    ins = list(t['md'].disasm(body, a))
    assert sum(i.size for i in ins) == len(body)
    if a != 0x514dc20:
        assert (ins[1].mnemonic, ins[1].op_str) == ('jne', '0x514dc20')
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
