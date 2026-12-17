"""Offline #115 system row metadata through object serialization."""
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
for va, expected in {
    0x60170a: b"{", 0x601d56: b"blockHash", 0x601d5f: b"blockNumber",
    0x451910: b"transactionIndex", 0x601da8: b"blockTimestamp",
    0x459f2c: b"from", 0x459eb4: b"hash", 0x455d40: b"0123456789abcdef",
    0x4790cd: b"0x",
}.items():
    assert read_va(data, va, len(expected)) == expected
    print(hex(va), expected)

decoder.detail = True
for start, spans in {
    0x232dff0: [(0x232e007, 0x232e057), (0x232e0c3, 0x232e132),
                (0x232e3e0, 0x232e46e), (0x232e5d0, 0x232e620)],
    0x16ef450: [(0x16ef45d, 0x16ef47f), (0x16ef582, 0x16ef5eb)],
    0x255bc60: [(0x255bc8d, 0x255bcfa)],
    0x22e0590: [(0x22e0590, 0x22e06b0), (0x22e074b, 0x22e0813)],
    0x299df00: [(0x299df00, 0x299e04f)],
    0x22d9da0: [(0x22d9f92, 0x22d9f97)],
    0x298a000: [(0x298a126, 0x298a13a)],
    0x258ff40: [(0x258ffa8, 0x258ffc6)],
    0x2967920: [(0x2967920, 0x296798d)],
    0x29fcce0: [(0x29fcce0, 0x29fcd44)],
}.items():
    end = extents[start]
    print(f"FDE {start:x}..{end:x}")
    code = list(decoder.disasm(read_va(data, start, end-start), start))
    for lo, hi in spans:
        selected = [i for i in code if lo <= i.address < hi]
        assert selected[0].address == lo, hex(lo)
        for i in selected:
            ref = f" -> {i.address+i.size+i.disp:x}" if "rip" in i.op_str else ""
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{ref}".rstrip())


def check(increment, stride, field_call):
    assert increment == bytes.fromhex("49ffc5")  # inc r13
    assert int.from_bytes(stride, "little") == 0x230
    assert field_call[0] == 0xe8
    assert 0x299dfb3 + struct.unpack("<i", field_call[1:])[0] == 0x258ff40


parts = [read_va(data, a, n) for a, n in [(0x232e105, 3), (0x232e602, 4), (0x299dfae, 5)]]
check(*parts)
for index, raw in enumerate(parts):
    changed = parts.copy()
    changed[index] = raw[:-1] + bytes([raw[-1] ^ 1])
    try:
        check(*changed)
    except AssertionError:
        print("rejected mutation", index)
    else:
        raise AssertionError("accepted mutation")
