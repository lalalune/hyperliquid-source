from itertools import product
from pathlib import Path
import runpy

folder = Path(__file__).resolve().parent
p = runpy.run_path(str(folder/'predicates.py'))
terms = p['paths'](55, True)
p['controls'](55, terms, [0x53795dc, 0x53795f1, 0x5379603, 0x5379ddb, 0x5379df2])
rows = bytearray()
markers = (0, 1, 2, 255, 256, 257, 0xffffffff)
for a, b, n in product(markers, markers, (0, 1, 4, 8)):
    left = bytearray(range(68))
    left[40:48] = n.to_bytes(8, 'little')
    right = left.copy()
    left[8:12] = a.to_bytes(4, 'little')
    right[8:12] = b.to_bytes(4, 'little')
    for off in [None, *range(12, 41), *range(48, 68)]:
        trial = right.copy()
        if off == 40:
            trial[40] ^= 1
        elif off is not None:
            trial[off] ^= 128
        rows.extend(left + trial + bytes([p['expected'](terms, left, trial)]))
p['check'](folder, 'optional_tail', rows)
