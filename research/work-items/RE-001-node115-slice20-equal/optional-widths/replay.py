from itertools import product
from pathlib import Path
import runpy

folder = Path(__file__).resolve().parent
p = runpy.run_path(str(folder.parent/'optional-tail/predicates.py'))
markers = (0, 1, 2, 255, 256, 257, 0x80000001, 0xffffffff)
rows = bytearray()
for tag, sites in [(46, [0x53792e8, 0x537930f, 0x537931d, 0x537932f]),
                   (72, [0x5379220, 0x5379235, 0x537917f, 0x5378f7a])]:
    terms = p['paths'](tag, True)
    p['controls'](tag, terms, sites)
    before = len(rows)
    for a, b, n in product(markers, markers, [0] if tag == 46 else range(9)):
        left = bytearray(range(48))
        left[40:48] = n.to_bytes(8, 'little')
        right = left.copy()
        left[8:12] = a.to_bytes(4, 'little')
        right[8:12] = b.to_bytes(4, 'little')
        for off in [None, *range(12, 41)]:
            trial = right.copy()
            if off == 40:
                trial[40] = (n+1) % 9
            elif off is not None:
                trial[off] ^= 128
            for x, y in [(left, trial), (trial, left)]:
                rows.extend(x + y + bytes([tag, p['expected'](terms, x, y)]))
    print(tag, 'rows', (len(rows)-before)//98, flush=True)
p['check'](folder, 'optional_widths', rows)
