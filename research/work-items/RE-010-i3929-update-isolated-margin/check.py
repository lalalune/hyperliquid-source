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
    0x25C02FE: (0x2C2D6F0, "the handler calls the exchange entry"),
    0x2C2D768: (0x2A8A770, "the state of the account"),
    0x447D43B: (0x4717ED0, "the perpetual account"),
    0x447D454: (0x44E8AE0, "a copy of it"),
    0x447D628: (0x4202460, "the writer"),
    0x4202495: (0x3CD25C0, "the position in the writer"),
    0x42024CB: (0x420ADB0, "or a new one"),
    0x4202639: (0x3CD25C0, "the position of the copy"),
    0x4202B3B: (0x4206F70, "the size hook"),
    0x4202B7D: (0x44831A0, "the margin of resting orders"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x25C0230: (0x64E5B38, 0x46AAC00, "the market of the asset"),
    0x2C2D975: (0x64E7B28, 0x447D1D0, "the gate"),
    0x447D217: (0x64E5078, 0x446BDD0, "what can leave the balance"),
    0x4202A89: (0x64E8BB0, 0x3BEB700, "what is left above the margin"),
    0x420AE0C: (0x64E6DC0, 0x3C43150, "the margin table"),
}
CODE = {
    0x25C0217: ("8b4608", "the asset"),
    0x25C021A: ("4c8b3e", "the amount"),
    0x25C024D: ("66c743107401", "a spot market is 0x174"),
    0x25C02C4: ("48f7d8", "the limit is on the amount without its sign"),
    0x25C02CB: ("48bacccccccccccccc0c", "the limit"),
    0x25C02D8: ("7336", "itself is too much"),
    0x25C0310: ("66c743105401", "and is 0x154"),
    0x2C2D76D: ("0fb6583c", "the mode of the account"),
    0x2C2D903: ("83fb02", "modes 0 and 1 go straight to the gate"),
    0x447D2A1: ("0f849f000000", "no account"),
    0x447D346: ("6641c704244b00", "is 0x4b"),
    0x447D2AA: ("0f84b2000000", "no amount"),
    0x447D362: ("6641c704244c00", "is 0x4c"),
    0x447D2EF: ("797a", "only for less than 0"),
    0x447D2F9: ("807c311c02", "the mark for isolated margin only"),
    0x447D300: ("6641c704245100", "is 0x51"),
    0x447D370: ("4939ed", "the amount is compared with what can leave"),
    0x447D373: ("7e09", "with the sign of both"),
    0x447D375: ("6641c704244e00", "more is 0x4e"),
    0x447D472: ("498d8609050000", "the cap of the leverage"),
    0x42025DE: ("498b4710", "the size of the position"),
    0x42025F4: ("0f8480020000", "if it is 0"),
    0x420287A: ("66b84d00", "is 0x4d"),
    0x42025FA: ("41833f01", "a position that is not isolated"),
    0x420267F: ("66b85000", "is 0x50"),
    0x42028E0: ("48034108", "the copy gets the amount"),
    0x42028E4: ("0f8017030000", "and an overflow"),
    0x4202C04: ("66b8c300", "is 0xc3"),
    0x4202A49: ("488b4748", "the balance of the copy"),
    0x4202A4D: ("4c29e0", "loses it"),
    0x4202A50: ("0f80b7010000", "and an overflow"),
    0x4202C10: ("66b8c400", "is 0xc4"),
    0x4202A5D: ("793a", "only an amount below 0 needs margin"),
    0x4202A7F: ("be01000000", "of this position alone"),
    0x4202A84: ("b904000000", "with the leverage up to the cap"),
    0x4202A97: ("786e", "which has to be there"),
    0x4202B07: ("66b84f00", "or it is 0x4f"),
    0x4202A99: ("4d036708", "the position gets the amount"),
    0x4202AAE: ("4d896708", "which is stored"),
    0x4202ABC: ("4829c1", "the balance loses it"),
    0x4202AC5: ("48894d00", "which is stored"),
    0x420AE2A: ("b803000000", "3 without tiers"),
    0x420AEE1: ("8b4118", "else the leverage of the first tier"),
    0x420AEE4: ("3c14", "up to 20"),
    0x420AF0F: ("31c9", "cross"),
}
# Data before .text has no difference between address and file offset.
DATA = {
    0x79B774: ("c7a3f202", "arm 37 has the weight of one"),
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
    for address, (want, what) in DATA.items():
        want = bytes.fromhex(want)
        if data[address:][: len(want)] != want:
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
    offsets += list(DATA)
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
