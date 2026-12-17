#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset.
RELRO = 0x2000  # The same for the table of precompiles.

# Rows of the precompile table: the address, then a relocated pointer at +24.
ROWS = {
    0x646E5C0: (0x806, 0x38E76F0, "the public address of the mark price"),
    0x646E5E0: (0x807, 0x38E8E40, "the public address of the oracle price"),
}
# Reads of a price row. The last byte of those at +0x20 is the offset.
CODE = {
    0x38E79BF: ("4c8b6c0820", "0x806 reads +0x20"),
    0x38E910F: ("4c8b2c08", "0x807 reads +0"),
    0x420565F: ("488b0401", "payments read +0"),
    0x24E5E40: ("4c8b2c08", "premiums read +0"),
    0x2894AE9: ("4c8b740820", "the band of limit prices reads +0x20"),
    0x3BEB8E8: ("488b541020", "the margin of one position reads +0x20"),
    0x3BEBB89: ("488b540120", "the margin of an account reads +0x20"),
    0x4480021: ("498b7c1f20", "the size of a trade reads +0x20"),
    0x4486856: ("488b440820", "the margin test of a fill reads +0x20"),
    0x447208B: ("488b440820", "the change of a position reads +0x20"),
    0x4487679: ("488b7c1020", "a resting order reads +0x20"),
}


def check(data: bytes) -> list[str]:
    bad = []
    for address, (precompile, target, what) in ROWS.items():
        at = address - RELRO
        pointer = struct.pack("<QQq", address + 24, 8, target)
        if data[at : at + 20] != precompile.to_bytes(20, "big") or pointer not in data[:0x200000]:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        at = address - TEXT
        want = bytes.fromhex(want)
        if data[at : at + len(want)] != want:
            bad.append(f"{address:#x} {what}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail: the offset of a read, and both halves of a row.
    offsets = [address - TEXT + len(want) // 2 - 1 for address, (want, _) in CODE.items()]
    offsets += [address - RELRO + 19 for address in ROWS]
    offsets += [data.index(struct.pack("<QQ", address + 24, 8)) + 16 for address in ROWS]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(offsets)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
