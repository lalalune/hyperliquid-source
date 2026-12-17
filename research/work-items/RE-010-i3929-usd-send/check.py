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
    0x2457C19: (0x2BFB080, "the body, after the lengths"),
    0x2BFB42B: (0x2BFAD60, "the fee"),
    0x2BFAD7F: (0x4200D90, "three free families"),
    0x2BFAF66: (0x3EE69C0, "a spot row makes an account known"),
    0x2BFAE8E: (0x3EE6740, "and so does a perpetual one"),
    0x44827CA: (0x4472EA0, "the credit"),
    0x44827E9: (0x4482950, "the fee is shared out"),
    0x2BFB721: (0x2C01570, "the new account"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2BFB0FC: (0x64E4E60, 0x43099F0, "the number"),
    0x2BFB141: (0x64E6468, 0x421E9D0, "and its units"),
    0x2BFB17F: (0x64E0B88, 0x150D640, "then the address"),
    0x2BFB4AE: (0x64E7A10, 0x4482740, "the settlement"),
    0x4482796: (0x64E5078, 0x446BDD0, "what can leave the balance"),
    0x44827B9: (0x64E7170, 0x447DB40, "the debit"),
}
CODE = {
    0x2BFB09D: ("b9e8030000", "the time goes into"),
    0x2BFB0A5: ("0f80ed060000", "units of 0.001 ms,"),
    0x2BFB798: ("6641c706ca00", "or it is 0xca"),
    0x2BFB0E3: ("488b00", "the first word of the user row"),
    0x2BFB0E6: ("4839c5", "has to be less"),
    0x2BFB0E9: ("0f86cd000000", "than this time"),
    0x2BFB1BC: ("6641c7065d00", "or it is 0x5d"),
    0x2BFB137: ("ba02000000", "half to even"),
    0x2BFB13C: ("b906000000", "of six decimals"),
    0x2BFB161: ("4885c0", "an amount of 0"),
    0x2BFB2DA: ("6641c7063200", "is 0x32"),
    0x2BFB19A: ("6641c706bb00", "a bad address is 0xbb"),
    0x2BFB380: ("6641c706ed00", "the sender is 0xed"),
    0x2BFB356: ("4183bf80000000", "is there a native token"),
    0x2BFB360: ("4983bf88000000", "and is it the first"),
    0x2BFB3A8: ("c644244020", "0x20 and zeros if not"),
    0x2BFB5FC: ("6641c7065f01", "a system address is 0x15f"),
    0x2BFB6F6: ("488928", "the time is kept"),
    0x2BFADD1: ("80783e00", "an account with the mark"),
    0x2BFAE16: ("b840420f00", "pays 1 USD"),
    0x2BFB00C: ("80b82c01000001", "the contract of the first token"),
    0x2BFB060: ("b201", "pays nothing and marks"),
    0x448275C: ("6641bf5e00", "an amount up to the fee is 0x5e"),
    0x4482761: ("4c29c8", "the rest"),
    0x4482768: ("0f8680000000", "has to be positive"),
    0x44827A1: ("6641bf3400", "then 0x34"),
    0x44827A6: ("4839e8", "if more than can leave"),
    0x44827D4: ("4d85f6", "a fee of 0 goes nowhere"),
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
