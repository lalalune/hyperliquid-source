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
    0x54F4C8C: (0x555F0D0, "`modify` calls the operation"),
    0x5862DA3: (0x555F0D0, "and so does each row of `batchModify`"),
    0x555F1C7: (0x517B760, "the new order is checked"),
    0x555F2FF: (0x58F9900, "the old one is looked up"),
    0x555F970: (0x58E36C0, "and removed"),
    0x555F9B6: (0x593B2F0, "what the removal left is settled"),
    0x555FC0A: (0x5591630, "the new one is placed"),
    0x555FD69: (0x58F87F0, "and takes over the links"),
}
# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x555F10F: (0x64E5B38, 0x46AAC00, "the market of the asset"),
}
CODE = {
    0x555F1D1: ("3da20100000f85", "a failed check ends it, before the lookup"),
    0x555F94E: ("4883f9027421", "nothing found skips the removal"),
    0x555F96A: ("41b902000000", "the reason of the removal"),
    0x555FC08: ("31c9", "no priority bid"),
    0x555FEBE: ("0fb76c243081fdc8000000", "0xc8 from the placement"),
    0x555FF24: ("66bd3d00", "becomes 0x3d"),
    0x54F4CA1: ("b00e", "success is tag 14"),
    0x54F4D2A: ("c6010f", "an error is tag 15"),
    0x5862E0E: ("4c3b642418", "only the end of the rows ends the loop"),
    0x58F991A: ("8039007462", "the kind of the ID"),
    0x58F9EAD: ("4084ed740a48c7430802000000", "`a` goes on without an old order"),
    0x58F9EBC: ("66c743103b00", "else it is 0x3b"),
    0x58F9EE1: ("0fb686a00000003a4231", "the same reduce-only"),
    0x58F9EF1: ("0fb686b20000003a4230", "the same side"),
    0x58F9EFD: ("0fb642193c020f94c1224e1080f901", "a limit order with a parent"),
    0x58F9F0E: ("66c743103c00", "else it is 0x3c"),
    0x58F9F31: ("4084ff740e", "`a` skips the time in force"),
    0x58F9F55: ("488d0d5ccf03fb", "its table"),
    0x58F9F65: ("c6421000", "the new order becomes `Alo`"),
    0x36C5AA8: ("488b47184883f8014883d000", "the number of rows, at least 1"),
}
# Data before .text has no difference between address and file offset.
DATA = {
    0x936EB8: ("7e30fc04", "0, `Alo`, as it is"),
    0x936EBC: ("5630fc04", "1 is 0x3c"),
    0x936EC0: ("ad30fc04", "2, `Gtc`, becomes `Alo`"),
    0x936EC4: ("5630fc04", "3 is 0x3c"),
    0x936EC8: ("5630fc04", "4 is 0x3c"),
    0x79B6E8: ("c8a3f202", "arm 2 has the weight of its rows"),
    0x79B710: ("c7a3f202", "arm 12 has the weight of one"),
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
