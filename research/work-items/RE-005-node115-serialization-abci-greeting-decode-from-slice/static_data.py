#!/usr/bin/env python3
"""Print the #115 data the 0x5821aa0 relocations address (parsed, never executed). MIT."""
import struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
d = open(ROOT / 'artifacts/node/115/hl-node', 'rb').read()
def at(va, n):
    s = next(s for s in sections(d) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
    o = s['offset'] + va - s['address']
    return d[o:o + n]
print('0x936692 18 B:', at(0x936692, 18))
print('0x4502d0 2 qwords:', struct.unpack('<QQ', at(0x4502d0, 16)))
print('0x450980 u32 words:', struct.unpack('<6I', at(0x450980, 24)))
print('0x935bfc jump table i32:', struct.unpack('<6i', at(0x935bfc, 24)), '-> targets', [hex(0x935bfc + x) for x in struct.unpack('<6i', at(0x935bfc, 24))])
