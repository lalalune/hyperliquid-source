#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset.

CALLS = {
    0x2BDF499: (0x2BDF8F0, "the begin-block work"),
    0x2BE2411: (0x2BF9910, "cancels the orders of one user"),
    0x2BF9A4C: (0x22F2000, "first those of perpetual markets"),
    0x2BF9AF2: (0x22F2160, "then those of spot markets"),
    0x22F2109: (0x23E33B0, "book by book"),
    0x23E3521: (0x23F64C0, "for the identifiers of the orders of the user"),
    0x23E35C8: (0x23CE3E0, "each with the cancel of a single order"),
    0x22F213B: (0x2D34FC0, "stored trigger orders are another call"),
    0x2BE24AE: (0x2DCEAF0, "clears the counts of the day"),
    0x2C067F9: (0x2C2CB40, "the action"),
}
CODE = {
    0x2BDF47C: ("0f8697030000", "begin-block work only in a later bucket"),
    0x2BE2379: ("48ffc0", "a time that has come counts once"),
    0x2BE2383: ("480f44c1", "at most to the largest integer"),
    0x2BE238B: ("41c7450800000000", "and is removed"),
    0x2BE23FB: ("ba02000000", "the selector of the cancel"),
    0x2BE240E: ("4531c9", "the last argument is 0"),
    0x2BF9A2A: ("884c2474", "which goes to the byte at +0x44"),
    0x22F2031: ("440fb65f44", "of what the cancel of a market reads"),
    0x22F211A: ("807c240f00", "and if it is 0, stored trigger orders"),
    0x22F211F: ("741f", "are left alone"),
    0x2BE249D: ("8b436c", "the date of the block before"),
    0x2BE24A0: ("3b4360", "and the date of this one"),
    0x2BE24A3: ("0f8d3d040000", "if not earlier, the counts stay"),
    0x2C2CB7E: ("483d00e1f505", "a volume of 1,000,000 USD"),
    0x2C2CB96: ("66c7031d01", "or tag 0x11d"),
    0x2C2CBA5: ("41f6c501", "before the action looks for a time"),
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        at = address - TEXT
        if data[at] != 0xE8 or address + 5 + relative(data, at + 1) != target:
            bad.append(f"{address:#x} {what}")
    rows = [(address - TEXT, address, row) for address, row in CODE.items()]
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
    # Each anchor must be able to fail.
    offsets = [address - TEXT + 1 for address in [*CALLS, *CODE]]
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
