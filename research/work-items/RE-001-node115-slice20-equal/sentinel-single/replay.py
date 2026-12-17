from itertools import product
from pathlib import Path
import runpy

folder = Path(__file__).resolve().parent
o = runpy.run_path(str(folder.parent/'sentinel-pair/oracle.py'))
p, sentinel = o['p'], o['sentinel']
rows = bytearray()
for tags, entry, sites in [
    ([4, 74, 121], 0x53790f2, [0x53790f8, 0x537910b, 0x537912f, 0x5379141]),
    ([84], 0x5379809, [0x5379810, 0x5379833, 0x5379842, 0x5379a87]),
]:
    p['require'](sorted(k for k, v in p['routes'].items() if v == entry) == tags)
    evaluate, coverage = o['oracle'](entry, sites)
    markers = [0, 1, sentinel-1, sentinel, sentinel+1, (1 << 64)-1]
    for x, y, n in product(markers, markers, range(9)):
        a = bytearray(range(48))
        a[8:16] = x.to_bytes(8, 'little')
        a[24:32] = n.to_bytes(8, 'little')
        for off in [None, *range(16, 25), *range(32, 48)]:
            b = a.copy()
            b[8:16] = y.to_bytes(8, 'little')
            if off == 24:
                b[off] = (n+1) % 9
            elif off is not None:
                b[off] ^= 128
            expected = evaluate(a, b)
            for tag in tags:
                rows.extend(a+b+bytes([tag, expected]))
    coverage()
p['check'](folder, 'sentinel_pair', rows)
