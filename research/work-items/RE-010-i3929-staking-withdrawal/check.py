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
    0x2C1677C: (0x2C697A0, "the staking part of cWithdraw"),
    0x3C3BF30: (0x36CB770, "the queue comes last"),
    0x5483A78: (0x54B66B0, "the begin-block work"),
    0x54BC8FB: (0x3BFA910, "the spot credit"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x54BC7D6: (0x64E78D0, 0x3BF61D0, "the price of the native token"),
    0x54BC80D: (0x64E7938, 0x3C3B790, "the payouts that are due"),
}
CODE = {
    0x2C1675B: ("48b8cccccccccccccc0c", "a limit"),
    0x2C16768: ("0f831a010000", "that is itself too much"),
    0x2C16888: ("66c743105401", "is 0x154"),
    0x2C697B4: ("8b8680000000", "without a native token"),
    0x2C697BA: ("66c74424600a01", "the result is 0x10a"),
    0x2C697E3: ("0f8443010000", "an amount of 0"),
    0x2C6992C: ("66c7033100", "is 0x31"),
    0x3C3BEA6: ("66c7004101", "a lock is 0x141"),
    0x3C3BDA0: ("4939dc", "then the balance"),
    0x3C3BDAA: ("66c7004201", "is too low: 0x142"),
    0x36CB7D7: ("66b94301", "0x143"),
    0x36CB7DB: ("4883780804", "above four rows"),
    0x54839C8: ("498b8d98410000", "the period"),
    0x54839E1: ("48f7f1", "divides the milliseconds"),
    0x54839E4: ("498b8da0410000", "the last bucket"),
    0x54839F0: ("498985a0410000", "is replaced by a later one"),
    0x5483A5B: ("0f86ad030000", "or nothing is done"),
    0x54B68CA: ("4c8d7360", "the clock of the state"),
    0x54BC791: ("83b88000000001", "a native token"),
    0x54BC798: ("0f851e030000", "is needed to pay out"),
    0x54BC8F1: ("31c9", "a credit"),
    0x54BC8F3: ("4989d8", "of the amount in the row"),
    0x3BFAA5E: ("488903", "goes to the total"),
    0x3BFAA66: ("4885d2", "and without a price no further"),
    0x3BF640F: ("0f849b000000", "a token in no pair"),
    0x3BF64B0: ("31c0", "has no price"),
    0x2C51F41: ("4883791004", "a token name of four bytes"),
    0x2C51F48: ("41813c2448595045", "HYPE"),
    0x2C51F52: ("4983be8000000000", "with a native token present"),
    0x2C51F5C: ("66b8ee00", "is 0xee"),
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
