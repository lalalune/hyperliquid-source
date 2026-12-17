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
    0x2A42B62: (0x2B7C760, "the request makes its reply here"),
    0x2A42C80: (0x2B7C760, "or here"),
    0x2EFF8F1: (0x2F06DA0, "the body is this object"),
    0x2F06DEB: (0x2EBFEB0, "first a list or null"),
    0x2F06E14: (0x2EBF720, "then an integer"),
}
CODE = {
    0x2B7C783: ("8b4668", "nanoseconds of the block clock"),
    0x2B7C78A: ("488b4660", "its date and seconds, at +0x60"),
    0x2B7C792: ("3b86044e0000", "compared with the date at +0x4e04"),
    0x2B7C7A5: ("3b8e084e0000", "the seconds"),
    0x2B7C7B8: ("3b8e0c4e0000", "and the nanoseconds"),
    0x2B7C83E: ("4869c080510100", "86,400 seconds a day"),
    0x2B7C855: ("4869c0e8030000", "1,000 milliseconds a second"),
    0x2B7C84A: ("4869c983de1b43", "nanoseconds to milliseconds"),
    0x2B7C861: ("4885c0480f4fc8", "a negative time is 0"),
    0x2B7C868: ("48b80000000000000080488903", "no statuses"),
    0x2B7C90B: ("48c744242001000000", "or one"),
    0x2EBFF78: ("c704306e756c6c", "no statuses are null"),
    0x2F06DE3: ("ba0f000000", "length of specialStatuses"),
    0x2F06E0C: ("ba04000000", "length of time"),
}
# Reference, and the text it leads to.
TEXTS = {
    0x2F06DD7: b"specialStatuses",
    0x2F06E00: b"time",
    0x2B7C8CE: b"\x05time=\xc0\x1d before post_only_until_time=\xc0\x00",
}


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        code = data[address - TEXT :][:5]
        if code[0] != 0xE8 or address + 5 + struct.unpack("<i", code[1:])[0] != target:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for address, text in TEXTS.items():
        code = data[address - TEXT :][:7]
        at = address + 7 + struct.unpack("<i", code[3:])[0]
        if code[1] != 0x8D or data[at : at + len(text)] != text:
            bad.append(f"{address:#x} {text}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail.
    offsets = [address - TEXT + 1 for address in [*CALLS, *CODE, *TEXTS]]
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
