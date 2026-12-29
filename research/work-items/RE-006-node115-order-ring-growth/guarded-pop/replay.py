"""Static arithmetic oracle for the retained #115 instruction rows."""
import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

source = Path(__file__).resolve().parents[2] / "RE-006-node115-book-level-ring-consume"
window = json.loads((source / "records.json").read_text(encoding="utf-8"))["windows"][0]
import book_insert_ring_115 as b
import capstone

image = b.load_image()
print(b.SHA256)
assert image.exact_fde(0x518e690) == (0x518e690, 0x518f039)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def body(start):
    lo, hi = image.exact_fde(start)
    at = image.offset(lo)
    return list(decoder.disasm(image.blob[at:at+hi-lo], lo))

actual = [[hex(i.address), i.bytes.hex(), i.mnemonic + " " + i.op_str]
          for i in body(0x518e690) if 0x518e870 <= i.address < 0x518e9d7]
assert actual == window["rows"]
for owner in (0x5911890, 0x5911b30):
    calls = [i for i in body(owner) if i.mnemonic == "call" and i.op_str == "0x518e690"]
    assert calls
    for i in calls:
        print(hex(owner), hex(i.address), i.bytes.hex(), i.op_str)
raw = b"".join(bytes.fromhex(row[1]) for row in window["rows"])
assert hashlib.sha256(raw).hexdigest() == "d463273b86e76f6e2286e2d260a2d30900e3f4e914de1ba5ffe38729fa82034f"
print(window["start"], raw.hex())


def year_part(year):
    # 0x518e8ca..0x518e944 before adding ordinal and epoch displacement
    cycles = 0 if year > 0 else 1 + (((1-year) * 0x51eb851f) >> 39)
    adjusted = year - 1 + cycles * 400
    century = adjusted * 0x51eb851f >> 37
    return (adjusted * 1461 >> 2) - century + (century >> 2) - cycles * 146097


for y in range(-262144, 262144):
    a = y-1
    assert year_part(y) == a*365 + a//4 - a//100 + a//400
print("year reductions checked", 1 << 19)

rng = random.Random(3915)
mask = 2**64-1
cases = bytearray()
stats = dict(pop=0, hold=0, wrap=0, carry=0, empty=0)
for index in range(4096):
    y = rng.choice([-262144, -400, -399, 0, 1, 1900, 1969, 1970, 2000, 2100, 2400,
                    262143, rng.randrange(-262144, 262144)])
    packed = y * 8192 + rng.randrange(8192)
    second = rng.choice([0, 1, 86399, 2**32-1, rng.getrandbits(32)])
    third = rng.choice([0, 999999, 1000000, 2**32-1, rng.getrandbits(32)])
    row = rng.randbytes(16) + struct.pack("<iII", packed, second, third) + rng.randbytes(4)
    days = year_part(packed >> 13) + ((packed >> 4) & 511) - 719163
    v = max(0, (days*86400 + second)*1000 + (third*0x431bde83 >> 50))
    off = rng.choice([0, 1, mask, mask-v, rng.getrandbits(64)])
    total = v + off
    threshold = mask if total >> 64 else total
    cap = rng.randrange(1, 9)
    h, n = rng.randrange(cap), rng.randrange(cap+1)
    for limit in (threshold, (threshold-1)&mask, (threshold+1)&mask):
        take = bool(n and limit >= threshold)
        new = h + take
        if new >= cap:
            new -= cap
            stats["wrap"] += 1
        stats["empty"] += n == 0
        stats["carry"] += bool(n and total > mask)
        stats["pop" if take else "hold"] += 1
        cases.extend(struct.pack("<BBB32sQQQBB", cap, h, n, row, limit, off, v, new, n-take))
subprocess.run([sys.argv[1]], input=cases, check=True)
print("matched", len(cases)//61, stats, hashlib.sha256(cases).hexdigest())
for i in (59, 51):
    altered = cases[:61]
    altered[i] ^= 1
    result = subprocess.run([sys.argv[1]], input=altered, capture_output=True)
    assert result.returncode == 101 and b"assertion" in result.stderr
    print("rejected changed expected byte", i)
