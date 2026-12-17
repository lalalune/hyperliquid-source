#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset. .rodata has no difference.

CALLS = {
    0x3C3FC80: (0x420B9C0, "a due row is captured"),
    0x3C3FC90: (0x3BE6F50, "and then the epoch is looked up"),
    0x420BAFF: (0x3CDBA10, "the row goes into the history"),
    0x420BB40: (0x3CEB5A0, "the oldest row goes out"),
    0x3C35145: (0x3BE6F50, "tokenDelegate looks up the same epoch"),
    0x3C12923: (0x420B9C0, "a hard fork captures a row"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x548994C: (0x64E4F40, 0x3C3F780, "the staking work of end_block"),
    0x2B41F2D: (0x64E7728, 0x3C12800, "the load for a hard fork"),
}
CODE = {
    0x54838F1: ("49894d30", "begin_block stores the round"),
    0x54838F5: ("49898d080e0000", "and the clock of the history"),
    0x5489941: ("498db424880d0000", "c_staking is at +0xd88 of the state"),
    0x3C3FC34: ("498b4e60", "the number of rows"),
    0x3C3FC3B: ("743d", "none: a row is due"),
    0x3C3FC5F: ("498b4e70", "the period"),
    0x3C3FC63: ("480308", "is added to the last round"),
    0x3C3FC66: ("48c7c0ffffffff", "up to the largest number"),
    0x3C3FC75: ("4939c4", "the round of the block"),
    0x3C3FC78: ("720b", "below it, no row is due"),
    0x3C3FC85: ("498d7e48", "the history"),
    0x3C3FC89: ("498bb680000000", "and its clock"),
    0x3C3513A: ("498d7d48", "the same history"),
    0x3C3513E: ("498bb580000000", "and clock in tokenDelegate"),
    0x3C35284: ("66c7009b00", "where no epoch is 0x9b"),
    0x420B9D4: ("0f1007", "a row has a copy of the limit"),
    0x420BB15: ("488b4360", "the number of rows"),
    0x420BB19: ("483b4378", "is compared with n_keep"),
    0x3C128E2: ("498b442418", "the load changes the version of the hard fork"),
    0x3C12910: ("4989b424f00d0000", "and only there the anchor is the round"),
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        at = address - TEXT
        if data[at] != 0xE8 or address + 5 + relative(data, at + 1) != target:
            bad.append(f"{address:#x} {what}")
    for address, (slot, target, what) in SLOTS.items():
        at = address - TEXT
        row = struct.pack("<QQq", slot, 8, target)
        if data[at : at + 2] != b"\xff\x15" or address + 6 + relative(data, at + 2) != slot:
            bad.append(f"{address:#x} {what}")
        elif row not in data[:0x200000]:
            bad.append(f"{slot:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail, and so must each relocation.
    offsets = [address - TEXT + 1 for address in [*CALLS, *SLOTS, *CODE]]
    offsets += [data.index(struct.pack("<QQ", slot, 8)) + 16 for slot, _, _ in SLOTS.values()]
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
