"""Verify retained edge repair and both apply-block caller paths offline."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    source = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                'leaf-occupancy' / 'trace.py'))
t = source['t']
print('RE-009 #3923 Linux x86-64 #115', t['digest'])
print('capstone', t['capstone'].__version__)
print('readelf', t['subprocess'].check_output(['readelf','-v'], text=True).splitlines()[0])
ins = source['ins']
for site in (0x4ca412a, 0x4ca4170, 0x4ca4190, 0x4ca419a, 0x4ca449b):
    i = ins[site]
    print(hex(site), i.mnemonic, i.op_str)
assert ins[0x4ca4190].op_str == 'word ptr [r13 + 0x1c2], 6'
assert ins[0x4ca419a].op_str == 'word ptr [rbp + 0x1c2], r14w'
for start in (0x4ca3ca0,0x5a04e40,0x5a06600):
    end = t['bounds'][start]
    pos = start-t['base']+t['offset']
    body = t['image'][pos:pos+end-start]
    print('FDE',hex(start),hex(end),t['hashlib'].sha256(body).hexdigest())
    code = list(t['md'].disasm(body,start))
    assert sum(i.size for i in code) == len(body)
    for i in code:
        if (0x4ca4100 <= i.address < 0x4ca44fa or
            (i.mnemonic=='call' and i.op_str in ('0x4de4a60','0x4de5ad0','0x51e06d0'))):
            print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
