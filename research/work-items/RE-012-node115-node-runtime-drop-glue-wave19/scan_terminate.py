"""Scan node 115 for cleanup calls through the row-list drop_slow slot 0x64e4fa0 that are followed directly by
mov rdi,reg; call _Unwind_Resume, and say whether a panic_in_cleanup call (call through a GOT slot) follows."""
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
shoff, = struct.unpack_from("<Q", data, 0x28)
count, = struct.unpack_from("<H", data, 0x3c)
sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
text = max((s for s in sections if s[1] == 1 and s[2] & 4), key=lambda s: s[5])
va0, blob = text[3], data[text[4]:text[4] + text[5]]
SLOT, RESUME, LO, HI = 0x64E4FA0, 0x63F0A50, 0x5A3D000, 0x5AAB700
inside, outside = [0, 0], [0, 0]
for m in re.finditer(rb"\xff\x15", blob):
    p = m.start()
    disp, = struct.unpack_from("<i", blob, p + 2)
    if va0 + p + 6 + disp != SLOT:
        continue
    nxt = blob[p + 6:p + 20]
    if nxt[:3] not in (b"\x48\x89\xdf", b"\x4c\x89\xf7", b"\x4c\x89\xff") or nxt[3] != 0xE8:
        continue
    d2, = struct.unpack_from("<i", nxt, 4)
    if va0 + p + 6 + 8 + d2 != RESUME:
        continue
    term = nxt[8:10] == b"\xff\x15"
    (inside if LO <= va0 + p < HI else outside)[term] += 1
print("slot 0x64e4fa0 cleanup calls in 0x5a3d000..0x5aab700: %d without terminate, %d with" % tuple(inside))
print("slot 0x64e4fa0 cleanup calls elsewhere: %d without terminate, %d with" % tuple(outside))
