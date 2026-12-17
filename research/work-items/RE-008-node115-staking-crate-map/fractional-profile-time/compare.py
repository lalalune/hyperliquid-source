"""Resolve compiled profile_duration against the node #115 load map."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

tmp = Path(sys.argv[1])
elf = sys.argv[2]
loads = []
for line in subprocess.check_output(["readelf", "-lW", elf], text=True).splitlines():
    if line.strip().startswith("LOAD "):
        loads.append(tuple(int(x, 16) for x in line.split()[1:5]))


def read(addr, size):
    for offset, base, _, length in loads:
        if base <= addr and addr + size <= base + length:
            with open(elf, "rb") as f:
                f.seek(offset + addr - base)
                return f.read(size)
    raise ValueError(addr)


base = 0x15ed960
target = read(base, 0x15edb81 - base)
source = (tmp / "body").read_bytes()
data = (tmp / "data").read_bytes()
assert len(source) == len(target) == 545
for name, body in [("source", source), ("target", target)]:
    print(name, len(body), hashlib.sha256(body).hexdigest(), body.hex())
print("raw equal bytes", sum(a == b for a, b in zip(source, target)))
relocs = subprocess.check_output(["readelf", "-rW", tmp / "one.o"], text=True)
resolved = bytearray(source)
destinations = [0x4599a0, 0x64e1890, 0x459090, 0x459090, 0x459360, 0x458d58]
rows = [line.split() for line in relocs.split("\n\n")[0].splitlines()
        if "R_X86_64_" in line]
for row, va in zip(rows, destinations, strict=True):
    off, _, kind, value, symbol, sign, addend = row
    pos = int(off, 16)
    assert (sign, addend) == ("-", "4")
    if kind == "R_X86_64_PC32":
        start = int(value, 16)
        constant = data[start:start+8]
        assert constant == read(va, 8)
        print(symbol, hex(va), constant.hex(), struct.unpack("<d", constant)[0])
    else:
        assert (kind, symbol, va) == ("R_X86_64_GOTPCREL", "round", 0x64e1890)
    print(off, kind, symbol, hex(va))
    struct.pack_into("<i", resolved, pos, va - (base + pos + 4))
assert resolved == target
print("resolved equal bytes", len(target), "of", len(target))
for pos in [0, 0x19, len(target)-1]:
    corrupt = resolved.copy()
    corrupt[pos] ^= 1
    assert corrupt != target
    print("rejected bit flip", hex(pos))
for va in [0x4559c0, 0x450e60]:
    print("round operand", hex(va), read(va, 16).hex())

slots = {0x64e7e88: 0x3d66200, 0x64e0f70: base, 0x64e1890: 0x63efe40}
actual = {}
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    if "R_X86_64_RELATIVE " in line:
        fields = line.split()
        slot = int(fields[0], 16)
        if slot in slots:
            actual[slot] = int(fields[3], 16)
assert actual == slots
for call, slot in [(0x3c3eb71, 0x64e7e88), (0x3c3ebe4, 0x64e7e88),
                   (0x3d66219, 0x64e0f70), (0x15ed977, 0x64e1890)]:
    opcode, disp = struct.unpack("<2si", read(call, 6))
    assert opcode == b"\xff\x15" and call + 6 + disp == slot
    print("call", hex(call), hex(slot), hex(actual[slot]))
