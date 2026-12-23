"""Static ELF checks for the lower header clock and parent dispatch."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

image = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(image).hexdigest()
if not __debug__ or digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    sys.exit("wrong image or assertions disabled")
print(digest, "capstone", capstone.__version__)
sec = {s["name"]: s for s in sections(image)}


def read(name, va, n):
    s = sec[name]
    i = va - s["address"]
    assert 0 <= i <= s["size"] - n
    start = s["offset"] + i
    return image[start:start+n]


fde = {r["start"]: r["end"] for r in fde_extents(image)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
for va in (0x2cdc130, 0x26e2c30, 0x2935ae0, 0x2cd79c0, 0x5822490, 0x58225c0,
           0x5822700, 0x1628f50):
    end = fde[va]
    print(f"FDE {va:x}..{end:x}")
    body = read(".text", va, end-va)
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        code[i.address] = i
        if va != 0x2cdc130 or 0x2cdc1f7 <= i.address < 0x2cdc41d:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def direct(raw, va):
    i = next(md.disasm(raw, va))
    assert i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
    return i.operands[0].imm


for site, target in [(0x2cdc1ff, 0x26e2c30), (0x26e2c72, 0x2935ae0),
                     (0x26e2c91, 0x2cd79c0), (0x2cdc230, 0x2cd79c0),
                     (0x2cdc26a, 0x2e3c2e0), (0x2cdc370, 0x2e3c6c0)]:
    assert direct(code[site].bytes, site) == target and target in fde
    corrupt = bytearray(code[site].bytes)
    corrupt[1] ^= 1
    assert direct(corrupt, site) != target
print("direct edges 6/6, altered displacements rejected 6/6")


def rip(va):
    i = code[va]
    return va + i.size + i.disp


rela = sec[".rela.dyn"]
relocs = {v: a for v, t, a in struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])) if t == 8}
for site, target in [(0x26e2d1a, 0x1628f50), (0x2935ba8, 0x58225c0),
                     (0x2935bd2, 0x5822700)]:
    assert relocs[rip(site)] == target
    print(f"{site:x} -> {rip(site):x} -> {target:x}")
for site, expected in [(0x2cdc3b4, b"BlockParent"), (0x2cdc3c0, bytes(12)+bytes([1,0,0,0])),
                       (0x26e2e25, b"\x12invalid time secs=\xc0\x07 nsecs=\xc0\x00")]:
    raw = read(".rodata", rip(site), len(expected))
    print(hex(rip(site)), raw.hex())
    assert raw == expected

# Derive first and excluded years from the wrapping compare in the calendar.
bias = code[0x162904b].operands[1].imm & 0xffffffff
threshold = code[0x1629051].operands[1].imm & 0xffffffff
for y in (threshold-bias, 2**32-bias):
    prev = y-1
    print("year, Unix seconds", y, (365*prev + prev//4 - prev//100 + prev//400 + 1 - 719163)*86400)
# Compare the compiled rotate/multiply predicate over the complete day.
for second in range(86400):
    value = (second * 0xeeeeeeef + 0xeeeeeeeb) & 0xffffffff
    rotated = (value >> 2) | ((value & 3) << 30)
    assert (rotated < 0x4444444) == (second % 60 == 59)
print("fraction admission predicate 86400/86400")
