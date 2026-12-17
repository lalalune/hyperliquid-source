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
    0x2BDABFE: (0x2C172E0, "a block reaches the entry of CSignerAction"),
    0x2C17594: (0x2C202B0, "an admission check"),
    0x2C175CD: (0x2C206B0, "and another"),
    0x2A8275D: (0x25C9510, "the time is written as text"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2C17624: (0x64E7738, 0x3C3B2B0, "is it the signer of a validator"),
    0x2C17661: (0x64E7740, 0x3C3C260, "then the action"),
    0x54BCAE1: (0x64E7940, 0x3C35FE0, "votes and times of the jail run out"),
}
CODE = {
    0x2C17559: ("66c740102001", "a blocked account is 0x120"),
    0x2C175E6: ("418b4c2410", "the address that came in is looked up"),
    0x2C175F8: ("4c8dad880d0000", "in c_staking"),
    0x2C1762C: ("0f843e010000", "and if it is no signer"),
    0x2C17770: ("66c743109900", "the result is 0x99"),
    0x2C17632: ("418b4668", "the action gets the time of the block"),
    0x2C17667: ("66817c2460a201", "0x1a2 is success"),
    0x54BC798: ("0f851e030000", "without a payout, the jail is next"),
}
# The class of action 0xc2 in the table for 0x86 and up. 2 is any signer.
DATA = {0x79DD60 + 0xC2 - 0x86: ("02", "any key may sign it")}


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
