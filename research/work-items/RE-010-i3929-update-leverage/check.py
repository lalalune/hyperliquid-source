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
    0x25BFE7E: (0x2C2CF50, "the handler calls the exchange entry"),
    0x2C2CFCF: (0x2A8A770, "the state of the account"),
    0x447C9E2: (0x4716BE0, "the perpetual account"),
    0x447CEE5: (0x4203000, "the writer"),
    0x420302E: (0x3CD25C0, "the position in the writer"),
    0x4203068: (0x420ADB0, "or a new one"),
    0x420328E: (0x4206F70, "the size hook"),
    0x42032C5: (0x44831A0, "the margin of resting orders"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x25BFDC5: (0x64E5B38, 0x46AAC00, "the market of the asset"),
    0x2C2D1EC: (0x64E6B80, 0x447C7D0, "the gate"),
    0x447C8B4: (0x64E6DC0, 0x3C43150, "the margin table"),
    0x447CBFB: (0x64E8BB0, 0x3BEB700, "what is left above the margin"),
}
CODE = {
    0x25BFDE2: ("66c743107401", "a spot market is 0x174"),
    0x46AACF7: ("66c7039501", "no spot pair is 0x195"),
    0x46AADF7: ("66c7036400", "no perpetual market is 0x64"),
    0x2C2CFD4: ("0fb6583c", "the mode of the account"),
    0x2C2D172: ("83fb02", "modes 0 and 1 go straight to the gate"),
    0x447C845: ("807c021c00", "the mark for isolated margin only"),
    0x447C84C: ("6641c7064700", "is 0x47 for cross"),
    0x447C8D6: ("b803000000", "3 without tiers"),
    0x447C991: ("0fb64118", "else the leverage of the first tier"),
    0x447C995: ("39c3", "is compared with the request"),
    0x447C999: ("6641c7064600", "more is 0x46"),
    0x447CA24: ("488b8c2468010000", "the size of the position"),
    0x447CA2C: ("4885c9", "if it is 0"),
    0x447CA2F: ("0f8417020000", "the margin checks are skipped"),
    0x447CC4C: ("488b542428", "up to the write"),
    0x447CA4B: ("7410", "an open position keeps its mode"),
    0x447CA52: ("6641c7064800", "or it is 0x48"),
    0x447CA90: ("48f7643220", "its value at the mark price"),
    0x447CB62: ("0fb64218", "gives a tier"),
    0x447D095: ("b832000000", "or 50 without one"),
    0x447CB6A: ("39c5", "which limits the leverage"),
    0x447D0A6: ("6641c7065300", "more is 0x53"),
    0x447CBD5: ("4539e6", "only for another table"),
    0x447CBF3: ("b902000000", "the maintenance margin"),
    0x447CC07: ("0f88b8040000", "has to be there"),
    0x447D0F6: ("6641c7065200", "or it is 0x52"),
    0x447CC0D: ("4439fd", "only for less leverage"),
    0x447CC2B: ("b901000000", "the margin of the leverage"),
    0x447CC39: ("0f88de040000", "has to be there"),
    0x447D11D: ("b84a000000", "or it is 0x4a"),
    0x447D122: ("4429e8", "less one for cross"),
    0x4203238: ("894838", "the margin table"),
    0x4203268: ("c70001000000", "isolated"),
    0x420325D: ("c70000000000", "cross"),
    0x420326E: ("896804", "the leverage"),
    0x4203271: ("48c7400800000000", "no isolated margin after cross"),
    0x42032B3: ("4139ef", "only a new leverage changes what orders hold"),
}
# Data before .text has no difference between address and file offset.
DATA = {
    0x79B77C: ("c7a3f202", "arm 39 has the weight of one"),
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
