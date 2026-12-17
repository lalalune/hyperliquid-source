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
    0x2C1D8D1: (0x2DB5DA0, "the row of the user"),
    0x2C1D8D9: (0x2424400, "or a new one"),
    0x2A3855B: (0x2C68E80, "the row of the address"),
    0x2A386D1: (0x2C68E80, "and on the slow path"),
    0x2CFF8E6: (0x2A24BE0, "the handler"),
    0x2CEB7B5: (0x243F0E0, "the removal"),
    0x2C08A0D: (0x2C76380, "the core of the name"),
}
RELOCATIONS = {
    0x64FD9F8: (0x3D1EA50, "the initializer of the row of nobody"),
    0x64E77D8: (0x64FD9F8, "where that row is"),
}
CODE = {
    0x2C1D8A1: ("80bbad42000000", "is the EVM on"),
    0x2C1D9F9: ("6641c7461092", "0x92 if not"),
    0x2C1D8B3: ("4080fd02", "2 is no choice"),
    0x2C1D8BD: ("4881c6f83f0000", "the table"),
    0x2C1D8DE: ("4088681c", "the byte is written at +0x1c"),
    0x242442D: ("c644241c00", "a new row has 0 there"),
    0x2424439: ("48c74424101a40f600", "and this constant at +0x10"),
    0x2424531: ("486bcb38", "rows of 0x38 bytes"),
    0x2C68F69: ("498dbf684b0000", "the table that is read"),
    0x2C68FA1: ("486bca38", "has rows of 0x38 bytes too"),
    0x3D1EA53: ("c6471c00", "the row of nobody has 0"),
    0x3D1EA5D: ("48c747101a40f600", "and the same constant"),
    0x2A38560: ("440fb6601c", "the answer is the byte at +0x1c"),
    0x2A386D6: ("0fb6401c", "and on the slow path"),
    0x2D0FB87: ("48b96520706172616d73", "e params"),
    0x2D0FB95: ("48b94e6f206d6f726520", "No more "),
    0x2D0FBCD: ("bea680ffff", "-32602"),
    0x2CEB683: ("4180beac42000000", "are spot sends off"),
    0x2CEB68D: ("66c745100801", "then 0x108"),
    0x2CEB69D: ("66c745101c00", "an address in the table at +0xa18 is 0x1c"),
    0x2CEB794: ("66b84701", "out twice is 0x147"),
    0x2CEB7C1: ("66b84801", "not out is 0x148"),
    0x2C0890A: ("4983fc65", "a name of 101 bytes"),
    0x2C08914: ("66c743105801", "is 0x158"),
    0x2C763A3: ("66b8e200", "more than 20"),
    0x2C763A7: ("4983fd14", "is 0xe2"),
    0x2C763B1: ("66b8e300", "less than 3"),
    0x2C763B5: ("4983fd03", "is 0xe3"),
    0x2C7658C: ("66b8e400", "a name that is taken is 0xe4"),
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        at = address - TEXT
        if data[at] != 0xE8 or address + 5 + relative(data, at + 1) != target:
            bad.append(f"{address:#x} {what}")
    for slot, (target, what) in RELOCATIONS.items():
        if struct.pack("<QQq", slot, 8, target) not in data[:0x200000]:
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
    offsets = [address - TEXT + 1 for address in [*CALLS, *CODE]]
    offsets += [data.index(struct.pack("<QQ", slot, 8)) + 16 for slot in RELOCATIONS]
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
