"""Reject the extent obtained with the plain instance's slice append."""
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
C.require(len(code) == 1054 and len(target) == 1077, 'control extent')
C.require(code[43:47] == bytes.fromhex('498b7710') and
          target[43:46] == bytes.fromhex('48ffc6'), 'length reload')
print('Slice append control', C.R.SHA, len(code), C.R.digest(code))
print('Opening brace and length update at +39', code[39:54].hex(), 'node', target[39:50].hex())
print('Rejected shorter control. No partial match counted.')
