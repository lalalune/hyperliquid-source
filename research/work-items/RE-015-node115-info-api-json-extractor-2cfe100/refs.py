#!/usr/bin/env python3
"""Every reference to 0x2cfe100 in node #115 (.rela.dyn words and call/jmp rel32), and the two vtables the README cites."""
import subprocess, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-data-objects'))
import scan
T = 0x2cfe100
node = scan.Node()
rel = node.relocations()
print('rela words naming', hex(T), [hex(a) for a, v in sorted(rel.items()) if v[2] == T])
sec = subprocess.run(['readelf', '-SW', str(ROOT / 'artifacts/node/115/hl-node')], capture_output=True, text=True).stdout
for line in sec.splitlines():
    if ' .text ' in line:
        f = line.split()
        i = f.index('.text')
        addr, off, size = int(f[i + 2], 16), int(f[i + 3], 16), int(f[i + 4], 16)
b = np.fromfile(ROOT / 'artifacts/node/115/hl-node', dtype=np.uint8, count=size, offset=off).astype(np.int64)
r = b[1:-3] | (b[2:-2] << 8) | (b[3:-1] << 16) | (b[4:] << 24)
r = np.where(r >= 2 ** 31, r - 2 ** 32, r)
pos = np.arange(len(r)) + addr
hit = np.nonzero((pos + 5 + r == T) & ((b[:-4] == 0xe8) | (b[:-4] == 0xe9)))[0]
print('call/jmp rel32 to', hex(T), [hex(addr + h) for h in hit])
for v in (0x6450450, 0x6453150):
    raw = node.read(v, 32)
    print(hex(v), raw.hex(), 'size', hex(int.from_bytes(raw[8:16], 'little')), 'align', int.from_bytes(raw[16:24], 'little'),
          'slots', dict((hex(a - v), hex(rel[a][2])) for a in range(v, v + 32) if a in rel))
