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
    0x2C0634A: (0x2C202B0, "an admission check"),
    0x2C06385: (0x2C206B0, "and another"),
    0x2C063DA: (0x2C68BB0, "then the delegation"),
    0x2C68DB1: (0x243C970, "a search in the list of the chain"),
    0x3C3BF30: (0x36CB770, "a withdrawal is queued last"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2C68D79: (0x64E7E78, 0x3C3A0B0, "the registration of the validator"),
    0x2C68DA5: (0x64E7E80, 0x46F40B0, "the list of the chain"),
    0x2C68E40: (0x64E7E88, 0x3D66200, "the end of the year"),
    0x2C68CDC: (0x64E7E70, 0x3C34FD0, "the ledger"),
    0x3C3BD94: (0x64E7B50, 0x3C3BF50, "all the stake of a user"),
}
CODE = {
    0x2C063B4: ("48b8cccccccccccccc0c", "a limit"),
    0x2C063C1: ("0f8310010000", "that is itself too much"),
    0x2C064D7: ("66c743105401", "is 0x154"),
    0x2C68BCA: ("66c74424200a01", "no native token is 0x10a"),
    0x2C68BEF: ("4d85f6", "an amount of 0"),
    0x2C68C44: ("66c7033300", "is 0x33"),
    0x2C68C2E: ("0f8418010000", "a validator takes back its own stake"),
    0x2C68DB9: ("7473", "outside the list it looks at the year"),
    0x2C68DBB: ("498b8590100000", "the stake that has to stay"),
    0x4221F8C: ("66b80b01", "too little free stake is 0x10b"),
    0x4222005: ("488d05945823fc", "the table of locks"),
    0x3C35862: ("493b8508030000", "too little of its own stake"),
    0x3C3586F: ("41c644241801", "closes a validator"),
    0x3C3BD83: ("4c03642440", "requirement and withdrawal"),
    0x3C3BDA0: ("4939dc", "are compared with the stake"),
    0x3C3BDAA: ("66c7004201", "or it is 0x142"),
    0x3C3C0D5: ("4d01f5", "free and delegated"),
    0x3C3C21B: ("4d2b2e", "less what is queued"),
    0x3C3C21E: ("4c0f42e8", "but not below 0"),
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
