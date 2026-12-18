"""Compare a same-size negative build retaining the value instead of the borrow."""
from pathlib import Path
import sys

import census as C

deps = Path(sys.argv[1])/C.R.TRIPLE/'release/deps'
objects = [f for p in deps.glob('indented-*.o') if p.read_bytes()[:4] == b'\x7fELF'
           for f in C.R.read_object(p)[0]]
image = C.R.Image(C.R.NODE.read_bytes())
print('control', C.R.SHA)
for va, (size, pattern, _, _) in C.SCOPE.items():
    _, code, fields = C.next_one(f for f in objects if pattern in f[0])
    target = image.body(va)
    mask = {i for r, _ in fields for i in range(r['offset'], r['offset'] + r['width'])}
    diff = [i for i, (x, y) in enumerate(zip(code, target, strict=True)) if i not in mask and x != y]
    C.require(len(code) == size and diff[0] == (713 if va == 0x50c9a90 else 394), 'control')
    C.require(not C.qualified(image, va, code, [f for f, _ in fields]), 'qualified negative')
    i = diff[0] - 1
    print(hex(va), size, C.R.digest(code), 'fields', len(fields), 'fixed mismatches', len(diff))
    print('offset', i, 'control', code[i:i+19].hex(), 'node', target[i:i+19].hex())
