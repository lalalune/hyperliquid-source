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
    0x55336DF: (0x5551140, "two admission checks"),
    0x553371B: (0x5551540, "before the text is read"),
    0x55338E0: (0x55F43A0, "the balance check"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x55338A2: (0x64E50C8, 0x421E240, "the fee parser"),
    0x55F4450: (0x64E6D20, 0x3BEB980, "the builder's account value"),
    0x55F4480: (0x64E7E90, 0x3C1A510, "the writer"),
}
CODE = {
    0x5533755: ("4883fa65", "101 bytes"),
    0x5533759: ("0f8237010000", "or more"),
    0x5533764: ("66c741105801", "are 0x158"),
    0x55338AD: ("3da2010000", "a fee that was read"),
    0x55338B4: ("4c8b442478", "is passed on as it is"),
    0x421E251: ("66bb3b01", "a bad text is 0x13b"),
    0x421E25E: ("807c16ff25", "it ends with %"),
    0x421E299: ("48c7442418e8030000", "units of 0.001%"),
    0x421E4BA: ("48b8ffffffffffffff7f", "2^63 - 1"),
    0x421E4C7: ("0f83fefdffff", "is too large"),
    0x55F43B7: ("4d85c0", "a fee of 0"),
    0x55F43BA: ("0f84b1000000", "skips the balance"),
    0x55F43C0: ("4883bed007000000", "no DEX"),
    0x55F43C8: ("0f8468010000", "is a panic"),
    0x55F4456: ("48817c2420ffe0f505", "99,999,999"),
    0x55F4468: ("7f07", "must be exceeded"),
    0x55F446A: ("66c7033801", "or it is 0x138"),
    0x3C1A5F4: ("48837c247800", "0"),
    0x3C1A5FA: ("0f8490000000", "removes"),
    0x3C1A607: ("66b93c01", "0x13c"),
    0x3C1A60B: ("4883f80a", "if ten"),
    0x3C1A60F: ("0f8771070000", "are exceeded"),
    0x3C1A75E: ("66b9a201", "a removal of nothing succeeds"),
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
