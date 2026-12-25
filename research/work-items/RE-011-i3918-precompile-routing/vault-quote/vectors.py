"""Static word-level model of the #115 quote arithmetic and its division call."""
import random
import capstone

with open("artifacts/node/115/hl-node", "rb") as image:
    def decode(va, end):
        image.seek(va - 4096)
        return {i.address: i for i in capstone.Cs(capstone.CS_ARCH_X86,
                capstone.CS_MODE_64).disasm(image.read(end - va), va)}

    code = decode(0x3694920, 0x3694ba9)
    div = decode(0x63efec0, 0x63eff7e)
assert code[0x3694b1f].op_str == "r10"
assert code[0x3694b4c].op_str == "0x3694b70"
assert code[0x3694b75].op_str.endswith(", 3")
assert div[0x63efec6].op_str == "0x63eff39"
assert [div[x].mnemonic for x in (0x63eff44, 0x63eff5b, 0x63eff64)] == ["div"] * 3
d = int(code[0x3694b28].op_str.split(", ")[1], 16)
w = 1 << 64
rng = random.Random(0x3694920)

def result(a, b, ceil):
    hi, lo = divmod(a * b, w)
    # 63eff39: high divisor half zero, d always exceeds 32 bits.
    if hi < d:
        high, low = 0, (hi * w + lo) // d
    else:
        high, rem = divmod(hi, d)
        low = (rem * w + lo) // d
    if ceil:
        carry, part = divmod(low * d, w)
        upper = (hi - carry - high * d - (lo < part)) % w
        if upper or (lo - part) % w:
            low = (low + 1) % w
            high += low == 0
    return (3, 0) if high else (0, low)

edges = [0, 1, 2, d-1, d, d+1, w//2, w-2, w-1]
for ceil in range(2):
    pairs = [(a, b) for a in edges for b in edges]
    for _ in range(5000):
        a = rng.randrange(1, w)
        b = rng.choice([rng.randrange(w), rng.randrange(d), min(w-1, w*d//a)])
        pairs.append((a, b))
    for a, b in pairs:
        print(ceil, a, b, *result(a, b, ceil))
