import math
import struct
import random

with open("artifacts/node/115/hl-node", "rb") as f:
    def bound(va):
        f.seek(va)
        return struct.unpack("<d", f.read(8))[0]
    low, high, last = map(bound, (0x459808, 0x459360, 0x458e50))
assert (low, high, last) == (-2**63, 2**63, 2**63-1024)
rng = random.Random(3918)
for bits in [0, 1, 0x3fe0000000000000, 0x3ff0000000000000, 0xbff0000000000000,
             0x7fefffffffffffff, 0x7ff0000000000000, 0x7ff8000000000001,
             0xfff0000000000000] + [rng.getrandbits(64) for _ in range(1024)]:
    share = struct.unpack("<d", struct.pack("<Q", bits))[0]
    for total in [0, 1, -1, 3, -3, 2**53+1, 2**63-1024, 2**63-1, -2**63,
                  rng.randrange(-2**63, 2**63)]:
        x = share * float(total)
        if math.isfinite(x):
            x = min(high, max(low, x))
        else:
            x = 0
        converted = 2**63-1 if x > last else math.trunc(x)
        print(bits, total, max(0, converted))
