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
    0x2C0F600: (0x2C202B0, "an admission check"),
    0x2C0F63D: (0x2C206B0, "and another"),
    0x2C0F65D: (0x2C77640, "then the action"),
    0x2C77AF7: (0x2C6BAD0, "the stake of a new validator"),
    0x2C77B7E: (0x2C94F00, "whose error is dropped"),
    0x3C3F046: (0x3C35A10, "a new validator begins in jail"),
    0x3C3E9F7: (0x3C35A10, "a changed address leads there"),
    0x3C3EA49: (0x3C36BA0, "a replaced signer is retired"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2C7770D: (0x64E4F48, 0x3C3F5A0, "the signer that a change replaces"),
    0x2C77793: (0x64E7F00, 0x3C377B0, "may it be replaced"),
    0x2C779C1: (0x64E7F08, 0x3C3B8E0, "the free stake"),
    0x2C77A3C: (0x64E7F10, 0x3C3D480, "the lists of validators"),
    0x3C3A776: (0x64E5BE8, 0x46F3FC0, "the addresses of the chain"),
}
CODE = {
    0x2C7766B: ("4983fd02", "the third form, unregister"),
    0x2C77671: ("6641c704249200", "is 0x92 before any check"),
    0x2C77695: ("80bee410000000", "is everybody admitted"),
    0x2C778E3: ("6641c704249800", "or it is 0x98"),
    0x2C77799: ("66b95501", "a signer that has to stay is 0x155"),
    0x2C777AF: ("4084ed", "a new address on a local chain"),
    0x2C777BB: ("0f85b0feffff", "is 0x92"),
    0x2C77890: ("4084ed", "so is a registration there"),
    0x2C778A2: ("48b8cccccccccccccc0c", "a limit"),
    0x2C77967: ("6641c704245401", "is 0x154"),
    0x2C778C8: ("80795000", "a profile that takes no stake"),
    0x2C778D2: ("6641c704240c01", "is 0x10c"),
    0x2C7797F: ("66c74424500a01", "no native token is 0x10a"),
    0x2C7799B: ("66ba4501", "less than the minimum is 0x145"),
    0x2C779D1: ("66ba0b01", "more than is free is 0x10b"),
    0x2C77A50: ("6641c70424a201", "success, also without the stake"),
    0x3C377C7: ("4080fe03", "Mainnet has a list of its own for signers"),
    0x3C3F01E: ("807c242000", "a flag of the action prevents the jail"),
    0x3C3E9D9: ("807c243500", "and so does that of a change"),
    0x3C3EA31: ("0f8449fdffff", "the same signer is not retired"),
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
