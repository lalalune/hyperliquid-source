#!/usr/bin/env python3
"""Print the #115 data the 0x5aaa460 relocations address (parsed, never executed). MIT."""
import struct
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
d = open(ROOT / 'artifacts/node/115/hl-node', 'rb').read()


def at(va, n):
    s = next(s for s in sections(d) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
    o = s['offset'] + va - s['address']
    return d[o:o + n]


print('0x93a9f1 6 B:', at(0x93a9f1, 6))
print('0x4553c0 u32 words:', struct.unpack('<4I', at(0x4553c0, 16)))
