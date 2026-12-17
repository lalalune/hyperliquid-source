"""Emit selected #115 ELF instructions and data for offline comparison."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
extents = {r["start"]: r["end"] for r in fde_extents(data)[1]}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
# Decode from the FDE start so selected addresses must be instruction boundaries.
for start, spans in {
    0x2d058b0: [(0x2d05b37, 0x2d05b7e), (0x2d05ba6, 0x2d05bc8),
                (0x2d05c25, 0x2d05c34), (0x2d05ec0, 0x2d05ec5)],
    0x2d10a60: [(0x2d10b31, 0x2d10b42)],
    0x1d6b1f0: [(0x1d6b279, 0x1d6b28a)],
    0x26e9e00: [(0x26e9e35, 0x26e9e57)],
    0x2a24880: [(0x2a24a70, 0x2a24a92), (0x2a24ab9, 0x2a24ad7)],
    0x2a0b330: [(0x2a0b3c5, 0x2a0b3d5), (0x2a0b3ee, 0x2a0b40d),
                (0x2a0b4a2, 0x2a0b4a8), (0x2a0b59a, 0x2a0b5b1), (0x2a0b7fd, 0x2a0b813)],
    0x2a0bf50: [(0x2a0bf82, 0x2a0bf8d), (0x2a0bfa5, 0x2a0bfbc),
                (0x2a0c006, 0x2a0c009), (0x2a0c1e6, 0x2a0c1e9), (0x2a0c265, 0x2a0c270)],
    0x260aba0: [(0x260ad36, 0x260ad72)],
}.items():
    end = extents[start]
    print(f"FDE {start:x}..{end:x}")
    code = list(decoder.disasm(read_va(data, start, end-start), start))
    for lo, hi in spans:
        selected = [i for i in code if lo <= i.address < hi]
        assert selected[0].address == lo
        for i in selected:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def check(table, literal):
    assert [0x6012b4 + x for x in struct.unpack("<6i", table)] == [
        0x2a0bfb7, 0x2a0bfb7, 0x2a0bfb7, 0x2a0bfb5, 0x2a0c265, 0x2a0c006]
    assert literal == b"null"


table = read_va(data, 0x6012b4, 24)
literal = read_va(data, 0x459f48, 4)
print("6012b4", table.hex(), "459f48", literal.hex())
check(table, literal)
for t, word in [(table[:16] + table[:4] + table[20:], literal), (table, b"Null")]:
    try:
        check(t, word)
    except AssertionError:
        print("rejected", t.hex(), word.hex())
    else:
        raise ValueError("mutation accepted")
