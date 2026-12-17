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
    0x2C3CD21: (0x23EA310, "the match loop of an order"),
    0x2C3CD5B: (0x2419810, "then the work for its fills"),
    0x4487C1E: (0x4203320, "the entry value is written by the position"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2419EE5: (0x64E5B40, 0x44896F0, "first the volume of the user"),
    0x2419FC8: (0x64E5B48, 0x448A370, "which is then read"),
    0x2419FDE: (0x64E5B50, 0x4487910, "then the position of the user"),
}
CODE = {
    0x2419FDB: ("4889da", "the position gets the fill in the form of the event"),
    0x4487926: ("488d8a20010000", "the second side is at +0x120"),
    0x448792D: ("85f6", "which a nonzero selector takes"),
    0x448794F: ("833901", "only a side with a position counts"),
    0x4487A68: ("488b8540020000", "the market is at +0x240"),
    0x42035B1: ("498b8650020000", "the lots are at +0x250"),
    0x420361B: ("4d8bb658020000", "a larger position adds the value at +0x258"),
    0x4203632: ("49894730", "to +0x30 of the position"),
    0x420369A: ("f20f5ed1", "a smaller one keeps the share of its size"),
    0x420377D: ("49c7473000000000", "a closed one has none"),
    0x420379E: ("498b8648020000", "another sign starts with the price at +0x248"),
    0x42037B9: ("48f7e2", "times the new size"),
}
# No anchors in data.
DATA = {}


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
    rows = [(address - TEXT, address, row) for address, row in CODE.items()]
    rows += [(address, address, row) for address, row in DATA.items()]
    for at, address, (want, what) in rows:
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
    # Each anchor must be able to fail, and so must each relocation.
    offsets = [address - TEXT + 1 for address in [*CALLS, *SLOTS, *CODE]] + [*DATA]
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
