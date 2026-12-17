#!/usr/bin/env python3
"""Decode the core::panic::Location at 0x6476678 in node #115 (static read, resolves the R_X86_64_RELATIVE file pointer)."""
import struct, sys
from pathlib import Path
root = Path(__file__).resolve().parents[3]
b = (root / 'artifacts/node/115/hl-node').read_bytes()
phoff, = struct.unpack_from('<Q', b, 0x20); n, = struct.unpack_from('<H', b, 0x38)
segs = [struct.unpack_from('<IIQQQQQQ', b, phoff + i * 56) for i in range(n)]
def rd(va, k):
    for t, fl, off, v, pa, fs, ms, al in segs:
        if t == 1 and v <= va < v + fs:
            return b[off + va - v: off + va - v + k]
LOC = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x6476678
shoff, = struct.unpack_from('<Q', b, 0x28); shn, = struct.unpack_from('<H', b, 0x3c)
ptr = None
for i in range(shn):
    nm, ty, fl, ad, of, sz, lk, inf, al, es = struct.unpack_from('<IIQQQQIIQQ', b, shoff + i * 64)
    if ty == 4:
        for j in range(of, of + sz, 24):
            o, info, a = struct.unpack_from('<QQq', b, j)
            if o == LOC and (info & 0xffffffff) == 8:
                ptr = a
_, ln, line, col = struct.unpack('<QQII', rd(LOC, 24))
print('Location 0x%x -> %s:%d:%d (RELATIVE addend 0x%x)' % (LOC, rd(ptr, ln).decode(), line, col, ptr))
