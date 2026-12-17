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
    0x2C17ACF: (0x245B670, "the native token comes first"),
    0x2C17B11: (0x2C202B0, "two admission checks"),
    0x2C17B4E: (0x2C206B0, "with the token as a key"),
    0x2C17B6F: (0x2C6BBF0, "then the deposit"),
    0x2C6BC72: (0x2A8A770, "the class of the account"),
    0x2C6BD65: (0x2C3D2E0, "the direct path"),
    0x2C3D4CE: (0x3BFA910, "the spot debit comes last"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2C3D37F: (0x64E64A0, 0x3BF4FA0, "is the balance enough"),
    0x2C3D481: (0x64E5AF8, 0x3BF4B00, "hold the amount"),
    0x2C3D49C: (0x64E78D0, 0x3BF61D0, "the price of the token"),
}
CODE = {
    0x245B6E6: ("66c7030a01", "no native token is 0x10a"),
    0x2C3D30D: ("48b8cccccccccccccc0c", "a limit"),
    0x2C3D31A: ("0f83e7000000", "that is itself too much"),
    0x2C3D407: ("66c7075401", "is 0x154"),
    0x2C3D34C: ("4d85f6", "an amount of 0"),
    0x2C3D423: ("66c7003000", "is 0x30"),
    0x3BF50B6: ("4801f3", "hold and amount"),
    0x3BF50B9: ("4839cb", "up to the total"),
    0x2C3D54C: ("66c7002d00", "or it is 0x2d"),
    0x2C3D42D: ("66ba4101", "a lock is 0x141"),
    0x2C3D43E: ("c7400800000000", "a past lock is cleared"),
    0x2C3D448: ("4c01f1", "the stake"),
    0x2C3D44B: ("0f82de010000", "can overflow"),
    0x2C3D62F: ("66bac300", "which is 0xc3"),
    0x2C3D451: ("488908", "and is stored"),
    0x2C3D4C3: ("b901000000", "a debit"),
    0x3BFAA0D: ("488903", "leaves the rest"),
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
