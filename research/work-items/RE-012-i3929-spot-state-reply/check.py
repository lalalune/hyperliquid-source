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
    0x2A3B0D0: (0x296A390, "the request reads the state here"),
    0x2A3B22A: (0x296A390, "or here"),
    0x296A4C6: (0x2CFB930, "stored balances to a map"),
    0x2CFB96E: (0x2384360, "each balance to a row"),
    0x2CFBA44: (0x26CF0B0, "sort"),
    0x296A9F2: (0x236B500, "map to list"),
    0x236B523: (0x294CC60, "row filter"),
    0x236B7F2: (0x294CC60, "row filter"),
    0x2F0E63C: (0x3C49700, "name of the token"),
    0x2F0E987: (0x2EBFD30, "total is a decimal"),
    0x2F0E9AE: (0x2EBFD30, "hold is a decimal"),
    0x2F0E9D9: (0x2EBFD30, "entryNtl is a decimal"),
    0x2F01488: (0x2F00030, "maxBuilderFee writes a bare integer"),
}
CODE = {
    0x296A3BB: ("488dbaf0030000", "spot balances of users are at +0x3f0"),
    0x296A53D: ("837c240c030f8244010000", "account modes below 3 have no portfolio margin"),
    0x26CF181: ("493bac2478ffffff73db", "rows are sorted by token"),
    0x294CDE4: ("660f2ed0", "total is not 0"),
    0x294CDF8: ("660f2ec1", "or hold is not 0"),
    0x294CE00: ("4885c9754a", "or one of three members for margin is there"),
    0x2F0E5D4: ("0fb64c24284883f9017754", "not an outcome token"),
    0x2F0E659: ("84c00f94c1", "its index is written"),
    0x2F0E662: ("4969d6580100000fb6441049", "decimals are byte +0x49 of the token"),
    0x3BF516E: ("0fb65408492a540848", "which is weiDecimals, after szDecimals"),
    0x2F0E6F2: ("660f5ed0660f115368", "total and hold are divided by the unit"),
    0x2F0E6FB: ("f20f114b78", "entryNtl"),
    0x3C4970B: ("4885d27442", "token 0 has its own name"),
    0x3C4976B: ("c70055534443", "USDC"),
    0x3C4972B: ("4c8b640838", "other names are at +0x38"),
    0x2F0E974: ("488d4b68", "total is +0x68"),
    0x2F0E99B: ("488d4b70", "hold is +0x70"),
    0x2F0E9C6: ("488d4b78", "entryNtl is +0x78"),
    0x2F01481: ("498b7608", "the fee word"),
}
# Reference to a constant, length of the instruction, and the constant.
NUMBERS = {
    0x2F0E6C9: (8, [1e8], "unit of entryNtl"),
    0x2F0E6AE: (7, [float(f"1e{n}") for n in range(25)], "powers of ten"),
}
# Relocated slots of two indirect calls.
SLOTS = {0x64E50A0: (0x2F0E5A0, "row conversion"), 0x64E5A60: (0x3C087B0, "outcome test")}


def slot(data: bytes, address: int) -> int:
    at = data.find(struct.pack("<QQ", address, 8))
    if at < 0:
        sys.exit(f"no relocation for {address:#x}")
    return at + 16


def number(data: bytes, address: int, size: int) -> int:
    return address + size + struct.unpack_from("<i", data, address - TEXT + size - 4)[0]


def check(data: bytes, slots: dict[int, int]) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        code = data[address - TEXT :][:5]
        if code[0] != 0xE8 or address + 5 + struct.unpack("<i", code[1:])[0] != target:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for address, (size, want, what) in NUMBERS.items():
        at = number(data, address, size)
        if data[at : at + 8 * len(want)] != struct.pack(f"<{len(want)}d", *want):
            bad.append(f"{address:#x} {what}")
    for address, (target, what) in SLOTS.items():
        if struct.unpack_from("<q", data, slots[address])[0] != target:
            bad.append(f"{address:#x} {what}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    slots = {address: slot(data, address) for address in SLOTS}
    if bad := check(data, slots):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail.
    offsets = [a - TEXT for a in [*CALLS, *CODE]] + [*slots.values()]
    offsets += [number(data, address, size) for address, (size, _, _) in NUMBERS.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(offsets)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
