"""Same-size negative control with no explicit reborrow of the compact serializer."""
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
refs = [f for f, _ in fields]
C.require(len(code) == len(target) == 1024 and len(refs) == 26, 'control extent')
C.require(not C.qualified(image, va, code, refs), 'control must fail')
masked = {i for f in refs for i in range(f['offset'], f['offset'] + f['width'])}
bad = [i for i in range(len(code)) if i not in masked and code[i] != target[i]]
i = 0x50bfee5 - va
C.require(bad and all(i <= j < i+10 for j in bad), 'load and compare')
print('Implicit reborrow', C.R.SHA, len(code), C.R.digest(code))
print('Fixed differences', bad)
print('At', hex(i), 'control', code[i:i+10].hex(), 'node', target[i:i+10].hex())
print('Rejected equal-length control.')
