import random

with open("artifacts/node/115/hl-node", "rb") as f:
    f.seek(0x44a96a9 - 4096)
    code = f.read(21)
assert code[:6].hex() == "48c1e80248b9"
assert code[14:].hex() == "48f7e148c1ea02"
mul = int.from_bytes(code[6:14], "little")
# For y=x>>2, y*mul/2^66 = y/25 + y*delta/(25*2^66).
# The extra term stays below the distance 1/25 to the next integer.
delta = 25*mul - 2**66
assert 0 <= delta and (2**62-1)*delta < 2**66

mask = 2**64 - 1
sign = 1 << 63
rng = random.Random(3918)
def emit(base, balance, tag, quote):
    acc = balance + (0 if tag & 1 else quote)
    if acc >> 64:
        acc = mask
    add = ((acc >> code[3]) * mul >> 64) >> code[-1]
    a = base & mask
    out = (a + add) & mask
    if (a ^ out) & (add ^ out) & sign:
        out = sign-1
    print(base, balance, tag, quote, out if out < sign else out-2**64)

for b in [-sign, -1, 0, sign-2, sign-1]:
    for n in [0, 1, 99, 100, 101, sign, mask-1, mask]:
        for t in (0, 1, 2, 255):
            for q in (0, 1, 99, 100, mask):
                emit(b, n, t, q)
for _ in range(10000):
    emit(rng.randrange(-sign, sign), rng.getrandbits(64), rng.getrandbits(8), rng.getrandbits(64))
