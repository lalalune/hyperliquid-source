"""Check how a non-generic escape helper affects the three call sites."""
from pathlib import Path
import sys

import census as C

deps = Path(sys.argv[1])/C.R.TRIPLE/'release/deps'
objects = [f for p in deps.glob('indented-*.o') if p.read_bytes()[:4] == b'\x7fELF'
           for f in C.R.read_object(p)[0]]
image = C.R.Image(C.R.NODE.read_bytes())
va, = C.SCOPE
_, code, fields = C.next_one(f for f in objects if C.SCOPE[va][1] in f[0])
target = image.body(va)
calls = [f for f, (k, v) in fields if k == 'symbol' and C.R.short(v).endswith('10escape_vec')]
C.require(len(code) == 970 and len(target) == 967 and len(calls) == 3, 'control extent')
print('Non-generic escape control', C.R.SHA, len(code), C.R.digest(code))
for f, j in zip(calls, (90, 185, 281), strict=True):
    i = f['offset']
    C.require(f['kind'] == 9 and code[i-2:i] == b'\xff\x15' and target[j-1] == 232, 'call')
    print('control', i-2, code[i-2:i+4].hex(), 'node', j-1, target[j-1:j+4].hex())
print('Rejected longer control. No partial match counted.')
