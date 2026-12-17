#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset.

CALLS = {
    0x2BDF499: (0x2BDF8F0, "the begin-block work"),
    0x44D91EC: (0x46A6370, "the price for the value in the first side"),
    0x44D9201: (0x46A6370, "and in the second"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2BDFCDC: (0x64E7898, 0x44D8590, "the rate of a market"),
    0x2BDFE9E: (0x64E78A8, 0x44770F0, "the payments of a DEX"),
}
CODE = {
    0x2BDF47C: ("0f8697030000", "begin-block work only in a later bucket"),
    0x2BDFAD6: ("488b8958410000", "the period of payments at +0x4158"),
    0x2BDFB4D: ("0f86d60a0000", "none in the same bucket"),
    0x2BDFFA4: ("48c7421000000000", "then the length of the samples is 0"),
    0x2BE06EC: ("488b8968410000", "the period of samples at +0x4168"),
    0x2BE0725: ("0f8644090000", "none in the same bucket"),
    0x2BE08B9: ("4881c1c8040000", "the collector gets the halted markets"),
    0x2BE096F: ("4883f802", "a record with tag 2 ends the list"),
    0x44D91C1: ("488d8648010000", "the value is at +0x148"),
    0x44D91D7: ("498d90a8000000", "the first side is at +0xa8"),
    0x44D91F4: ("498d95c8000000", "the second at +0xc8"),
    0x58E159D: ("c1e605", "a side has 32 bytes"),
    0x58E15A4: ("4881c7a8000000", "from +0xa8, so bids come first"),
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
    rows = [(address - TEXT, address, row) for address, row in CODE.items()]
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
