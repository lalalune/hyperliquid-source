"""Static comparison of the ordinary collector lookup with its memcmp slots."""
from pathlib import Path
import runpy
import re
import struct

if not __debug__:
    raise SystemExit('assertions required')
shared = runpy.run_path(str(Path(__file__).resolve().parents[1]/'collector-last-row/check.py'))
start = 0x57f8090
slot = 0x64dfb50
sites = [0x4dda1c8, 0x514f89b, 0x51502cb, 0x57d4ff8, 0x57d5478, 0x5a3024b, 0x5a32891]
raw = shared['target'](start, 0x57f825b, sites)
body, rel = shared['build']('locate')
assert (body, rel) == shared['build']('locate')
assert len(body) == len(raw) == 459
records = [l.split() for l in rel.splitlines() if re.match('^[0-9a-f]{16} ', l)]
offsets = [0x44, 0xb4, 0x108, 0x171, 0x19c]
assert [int(r[0], 16) for r in records] == offsets
assert all(r[1:] == ['R_X86_64_GOTPCREL', 'memcmp-0x0000000000000004'] for r in records)
line, = [l for l in shared['run']('readelf', '-rW', shared['NODE']).splitlines()
         if l.startswith('00000000064dfb50 ')]
print(line)
assert line.split()[2:] == ['R_X86_64_GLOB_DAT', '0000000000000000', 'memcmp@GLIBC_2.2.5', '+', '0']
for i in offsets:
    assert body[i:i+4] == bytes(4)
    print(hex(i), 'target slot', hex(start+i+4+struct.unpack_from('<i', raw, i)[0]))


def resolve(got):
    linked = bytearray(body)
    for i in offsets:
        struct.pack_into('<i', linked, i, got-(start+i+4))
    return linked


print('raw differing offsets', [i for i in range(len(raw)) if body[i] != raw[i]])
linked = resolve(slot)
assert linked == raw and resolve(slot+8) != raw
for i in range(len(raw)):
    damaged = bytearray(raw)
    damaged[i] ^= 1
    assert linked != damaged
print('resolved 459/459, rejected wrong slot and 459 single-bit changes')
