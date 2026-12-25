"""Resolve the direct and RIP-relative summary path calls from static ELF data."""
import subprocess
import sys
from pathlib import Path

assert __debug__
node = Path(sys.argv[1])
rels = subprocess.check_output(["readelf", "-rW", node], text=True)
slots = {}
for line in rels.splitlines():
    fields = line.split()
    if len(fields) == 4 and fields[2] == "R_X86_64_RELATIVE":
        slot = int(fields[0], 16)
        if slot in (0x646e6f8, 0x64e6d20):
            slots[slot] = int(fields[3], 16)
assert slots == {0x646e6f8: 0x38e2e10, 0x64e6d20: 0x3beb980}

def destination(pc, data):
    # Direct near call or indirect through RIP + signed disp32.
    prefix = data[:-4]
    assert prefix in (b"\xe8", b"\xff\x15")
    addr = pc + len(data) + int.from_bytes(data[-4:], "little", signed=True)
    return slots.get(addr) if len(prefix) == 2 else addr

sections = subprocess.check_output(["readelf", "-SW", node], text=True)
section = next(line for line in sections.splitlines() if " .text " in line)
print(section.strip())
base, offset, length = (int(x, 16) for x in section.split()[3:6])

with node.open("rb") as image:
    for pc, size, expected in [(0x38e3146, 5, 0x4716be0),
                               (0x38e3184, 6, 0x3beb980),
                               (0x38e3379, 5, 0x46de430)]:
        assert base <= pc and pc + size <= base + length
        image.seek(offset + pc - base)
        data = bytearray(image.read(size))
        assert destination(pc, data) == expected
        data[-4] ^= 1
        assert destination(pc, data) != expected
        print(hex(pc), "->", hex(expected), "displacement corruption rejected")
