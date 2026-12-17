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
    0x2C1BA9E: (0x2C202B0, "two admission checks"),
    0x2C1BAD3: (0x2C206B0, "with DEX 0 as the key"),
    0x2C1BB0D: (0x23989E0, "then the amount is read"),
    0x2398B94: (0x2C037A0, "then the transfer"),
    0x2C037E7: (0x2A82EA0, "on the balances of DEX 0"),
    0x2A834CB: (0x3BFA910, "the spot debit"),
    0x2A834F8: (0x4472EA0, "then the perpetual credit"),
    0x446BE78: (0x47171F0, "the row of the user"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2A83171: (0x64E5078, 0x446BDD0, "what can leave the perpetual balance"),
    0x2A831A6: (0x64E64A0, 0x3BF4FA0, "is the spot balance enough"),
    0x446BE5D: (0x64E5AE8, 0x421A520, "eight addresses hold nothing back"),
}
CODE = {
    0x2C037BB: ("66c7030801", "sends are off is 0x108"),
    0x2C037D4: ("3401", "the direction is toPerp inverted"),
    0x2A8312D: ("b964000000", "spot units are 100 times smaller"),
    0x2A8314D: ("66bd0601", "too little in spot is 0x106"),
    0x2A83185: ("66bd3400", "too little in perpetuals is 0x34"),
    0x2A83189: ("4839c8", "what can leave"),
    0x2A8318C: ("0f82c0000000", "has to reach the amount"),
    0x2A831B6: ("66bda201", "an amount of 0 is a success"),
    0x2A831C1: ("0f8e8b000000", "after both checks"),
    0x446BE6B: ("4981c6a8000000", "in the table at 0xa8"),
    0x446BE86: ("488b4048", "the word at 0x48"),
    0x446BF1D: ("4929c7", "is taken off the balance"),
    0x446BF20: ("4c0f42f9", "down to 0"),
    0x44833DC: ("4c8b7b48", "0x44831a0 keeps the order margin"),
    0x448340B: ("4c897b48", "in the same word"),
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
