"""Trace the count and index routes from registration through the archive."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
extents = {r["start"]: r["end"] for r in fde_extents(data)[1]}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rela = next(s for s in sections(data) if s["name"] == ".rela.dyn")
rows = data[rela["offset"]:rela["offset"] + rela["size"]]
slots = {a: v for a, k, v in struct.iter_unpack("<QQq", rows) if k == 8}
for a, n in [(0x602480, 36), (0x6024df, 39)]:
    print(hex(a), read_va(data, a, n))
for base, dest in [(0x64507e8, 0x2dd5490), (0x64509f8, 0x2dd5670),
                   (0x6450a68, 0x2d0a2e0), (0x6450aa8, 0x2d07e10),
                   (0x64457c0, 0x2a29310), (0x6445830, 0x2a29d30)]:
    assert slots[base + 24] == dest
    print(f"RELATIVE {base+24:x} -> {dest:x}")
assert slots[0x64e2250] == 0x171fb30
print("RELATIVE 64e2250 -> 171fb30")

# Start each decode at an authenticated unwind boundary.
for start, spans in {
    0x2a05f60: [(0x2a061c7, 0x2a061e0), (0x2a062d5, 0x2a062ee)],
    0x2d02780: [(0x2d027e8, 0x2d027f4)],
    0x2d03120: [(0x2d03188, 0x2d03194)],
    0x2dd5490: [(0x2dd551c, 0x2dd5528)],
    0x2dd5670: [(0x2dd56fc, 0x2dd5708)],
    0x2d0a2e0: [(0x2d0a4f2, 0x2d0a506), (0x2d0a582, 0x2d0a5a0)],
    0x2d07e10: [(0x2d08062, 0x2d08090), (0x2d0812a, 0x2d08146)],
    0x2a29310: [(0x2a294dc, 0x2a2951d), (0x2a29541, 0x2a2955a), (0x2a295d4, 0x2a295da)],
    0x2a29d30: [(0x2a29f33, 0x2a29f76), (0x2a29f9a, 0x2a29fae)],
    0x2a0c2d0: [(0x2a0c2fe, 0x2a0c307), (0x2a0c349, 0x2a0c359),
                (0x2a0c372, 0x2a0c38f), (0x2a0c447, 0x2a0c44d),
                (0x2a0c540, 0x2a0c56c), (0x2a0c70d, 0x2a0c72e), (0x2a0c759, 0x2a0c790)],
    0x2a0c920: [(0x2a0c94e, 0x2a0c95e), (0x2a0c99d, 0x2a0c9ac),
                (0x2a0c9ca, 0x2a0c9e7), (0x2a0ca86, 0x2a0ca8c),
                (0x2a0cb8e, 0x2a0cbcc), (0x2a0cd5d, 0x2a0cd8d)],
    0x171fb30: [(0x171fb41, 0x171fb6c), (0x171fbd1, 0x171fbfc),
                (0x171fc3f, 0x171fc6e), (0x171fc9a, 0x171fca1), (0x171fd85, 0x171fd94)],
}.items():
    end = extents[start]
    print(f"FDE {start:x}..{end:x}")
    code = list(decoder.disasm(read_va(data, start, end-start), start))
    for lo, hi in spans:
        selected = [i for i in code if lo <= i.address < hi]
        assert selected[0].address == lo
        for i in selected:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def check(calls, condition):
    for pc, raw in calls.items():
        assert raw[0] == 0xe8 and pc + 5 + struct.unpack("<i", raw[1:])[0] == 0x2a0bf50
    assert condition == b"\x73"  # unsigned index >= vector length


calls = {pc: read_va(data, pc, 5) for pc in (0x2a0c37e, 0x2a0c9d6)}
branch = read_va(data, 0x171fc9f, 1)
check(calls, branch)
for change in [*calls, 0x171fc9f]:
    bad = calls.copy()
    if change in bad:
        raw = bad[change]
        bad[change] = raw[:1] + bytes([raw[1] ^ 1]) + raw[2:]
    try:
        check(bad, branch if change in bad else b"\x77")
    except AssertionError:
        print(f"mutation rejected {change:x}")
    else:
        raise ValueError("mutation accepted")
