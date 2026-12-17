#!/usr/bin/env python3
"""RE-004: resolve GOT slot 0x64df830 (called at 0x3bfabe1 with only a Location in rdi) to its RELATIVE target
and print the panic message that target passes (rsi=0x2b bytes). Static read of the node #115 ELF only."""
import hashlib, struct
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = next(p for p in (HERE, *HERE.parents) if (p / 'artifacts/node/115/hl-node').is_file())
d = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(d).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
phoff = struct.unpack_from('<Q', d, 0x20)[0]; n = struct.unpack_from('<H', d, 0x38)[0]
segs = []; dyn = None
for i in range(n):
    t, fl, o, v, pa, fs, ms, al = struct.unpack_from('<IIQQQQQQ', d, phoff + 56 * i)
    if t == 1: segs.append((v, o, fs))
    if t == 2: dyn = (o, fs)
def off(va):
    for v, o, sz in segs:
        if v <= va < v + sz: return o + va - v
tags = {}
for i in range(0, dyn[1], 16):
    tg, val = struct.unpack_from('<qQ', d, dyn[0] + i)
    if tg == 0: break
    tags[tg] = val
ro = off(tags[7]); rel = {}
for i in range(ro, ro + tags[8], 24):
    a, info, add = struct.unpack_from('<QQq', d, i)
    if info & 0xffffffff == 8: rel[a] = add
call = d[off(0x3bfabe1):off(0x3bfabe1) + 6]
assert call[:2] == b'\xff\x15'
slot = 0x3bfabe7 + struct.unpack_from('<i', call, 2)[0]
fn = rel[slot]
print('call site 0x3bfabe1 -> GOT slot %#x -> RELATIVE %#x' % (slot, fn))
body = d[off(fn):off(fn) + 0x20]
assert body[4:7] == b'\x48\x89\xfa' and body[7:10] == b'\x48\x8d\x3d' and body[14] == 0xbe
msg_va = fn + 14 + struct.unpack_from('<i', body, 10)[0]
ln = struct.unpack_from('<I', body, 15)[0]
print('target %#x: rdx=Location, rdi=%#x, esi=%#x ->' % (fn, msg_va, ln), d[off(msg_va):off(msg_va) + ln].decode())

