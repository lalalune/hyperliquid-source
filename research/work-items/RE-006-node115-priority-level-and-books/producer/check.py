"""RE-006 #3915. Static checks on the ordinary perpetual priority producer."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

image = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #3915 Linux x86-64 #115", digest)


def table(va, targets):
    offsets = unpack_from(f"<{len(targets)}i", image, va)
    actual = [va + offset for offset in offsets]
    print(hex(va), image[va:va + 4 * len(targets)].hex(), *map(hex, actual))
    assert actual == targets


table(0x6105B8, [0x2D41BDB, 0x2D42250, 0x2D42269, 0x2D41BDB])
table(0x60A768, [0x2C29666, 0x2C29894, 0x2C29953, 0x2C29666])
table(0x5EC788, [0x23EC5EC, 0x23EC5CE, 0x23EC643, 0x23EC5CE, 0x23EC5CE])

# Section coordinates in static.log. Both divsd instructions use RIP+disp32.
for va in (0x3BF0728, 0x2C2EE3E):
    addr = va + 8 + unpack_from("<i", image, va - 0x1000 + 4)[0]
    divisor, = unpack_from("<d", image, addr)
    print(hex(va), hex(addr), image[addr:addr + 8].hex(), divisor)
    assert addr == 0x458CD0 and divisor == 100_000_000

# Decode just the immediate and condition fields of the reviewed instruction
# forms. Other stages are conditional on success. No target code is loaded.
def project(tag, bid, change=None):
    def field(va, size=1):
        raw = image[va - 0x1000:va - 0x1000 + size]
        return change[1] if change and change[0] == va else int.from_bytes(raw, "little")

    if tag == field(0x2D41B81) and bid >= field(0x2D41B87, 4):
        return "cap"
    cc = field(0x2C29673)
    assert cc in (0x94, 0x95)  # sete / setne after test edx,edx
    enabled = tag == field(0x2C29668) and ((bid != 0) == (cc == 0x95))
    # mov qword imm32 sign extends. js skips the tag load, leaving ECX zero.
    negative = field(0x27034C0, 4) >> 31
    ecx = 0 if negative else int(enabled)
    return bid if ecx == field(0x23EE915) else None


cases = [(0, 0, None), (0, 99, None), (3, 0, None), (3, 1, 1),
         (3, 100_000_000, 100_000_000), (3, 100_000_001, "cap"),
         (3, 0xFFFF_FFFF, "cap")]
for tag, bid, expected in cases:
    actual = project(tag, bid)
    print("group", tag, "raw", bid, "priority", actual)
    assert actual == expected

for mutation in [(0x2D41B87, 100_000_000), (0x2C29673, 0x94),
                 (0x27034C0, 0xFFFFFFFF), (0x23EE915, 0)]:
    failures = [(tag, bid, expected, project(tag, bid, mutation))
                for tag, bid, expected in cases if project(tag, bid, mutation) != expected]
    print("changed field", hex(mutation[0]), hex(mutation[1]), "mismatches", failures)
    assert failures
