"""Static replay of validator profiles on both sides of separator keys."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
leaf = runpy.run_path(str(here.parent / 'validator-profile-leaves/compare.py'))
base = leaf['base']
node = leaf['node']


def cases():
    for flags, right in [(0, 5), (31, 5), (1, 9), (30, 10)]:
        pool = bytearray(640 * 3)
        node(pool, 0, 5, 1)
        struct.pack_into('<QQ', pool, 544, base + 640, base + 1280)
        node(pool, 640, 0, 5, base, 0)
        node(pool, 1280, 6, right, base, 1)
        yield from leaf['records'](flags, pool, 1, 6 + right)


leaf['trace']()
leaf['ctx']['compare'](cases())
