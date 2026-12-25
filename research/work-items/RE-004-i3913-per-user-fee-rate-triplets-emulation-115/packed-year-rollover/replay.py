"""Static #115 fee key rollover oracle. Run from repository root."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import x86_115 as x

blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha)
image = x.Image(blob)
entry = image.relative()[0x64e0aa0]
assert entry == 0x16290d0
for a, b in [(entry, 0x16292fc), (0x3674670, 0x3674a39)]:
    assert image.exact_fde(a) == (a, b)
    print("FDE", hex(a), hex(b))
for va, n in [(0x3674702, 6), (0x1629269, 11), (0x162929b, 1)]:
    at = image.offset(va)
    print(hex(va), blob[at:at+n].hex())
at = image.offset(0x46be3b)
flags = blob[at:at+400]
machine = x.Machine(image)
wrong = []
for year in range(2000, 2400):
    today = ((year + 1) << 13) | 16 | flags[(year + 1) % 400]
    result = machine.run(entry, {x.RDI: today, x.RSI: 0xffffffff}) & 0xffffffff
    assert result >> 13 == year and result & 15 == flags[year % 400]
    if result & 7 == 7:
        wrong.append(year)
    if year == 2019:
        print("Jan1 -> Dec31", hex(today), hex(result))
assert 2019 in wrong and 0x1629270 in machine.seen
print("Monday-as-zero mismatches", len(wrong), "of 400")
print("flags", flags.hex())
