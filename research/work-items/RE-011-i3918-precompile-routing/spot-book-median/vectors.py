"""Compare the logical Rust implementation to the traced register operations."""
from itertools import product
from random import Random

mask = (1 << 64) - 1
sign = 1 << 63
rng = Random(3918)
levels = [0, 1, -1, 2, -2, -sign, sign-1, -sign+1] + [
    rng.randrange(-sign, sign) for _ in range(24)]
prices = [0, 1, 2, 3, mask, mask-1, sign, sign-1] + [
    rng.getrandbits(64) for _ in range(24)]

def side(x):
    neg = -x & mask
    return x & mask if neg & sign else neg  # neg; cmovs

for a, b, last in product(levels, levels, prices):
    values = [v for v in (side(a), side(b)) if v]
    values.append(last)
    values.sort()
    n = len(values)
    if n & 1:
        result = values[((n & ~1) * 4) // 8]
    else:
        x, y = values
        result = (x & y) + ((x ^ y) >> 1)
    print(a, b, last, result or last)
