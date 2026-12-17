#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset

CALLS = {
    0x2C034FA: (0x2C00460, "subAccountSpotTransfer goes on in the conversion of spotSend"),
    0x245B84A: (0x2C00460, "as spotSend does"),
    0x2C005D7: (0x2BFD360, "and then in the body of spotSend"),
}
CODE = {
    0x2C032E1: ("80794400", "the direction byte at +0x44 orders the two accounts"),
    0x2C0347B: ("66c707e900", "0xe9 if the sub-account is not of the signer"),
    0x2C034BF: ("4983f965", "then 101 bytes of the token"),
    0x2C034D0: ("4883792865", "and of the amount"),
    0x2C034F6: ("6a00", "no time"),
    0x245B843: ("41ff7668", "where spotSend passes its time"),
    0x245B847: ("6a01", "which is present"),
    0x2C00539: ("ba01000000", "both amounts are converted in the tolerant mode"),
    0x2C005BE: ("48c744242003000000", "both requests have the kind 3"),
    0x2BFD68B: ("83bc240003000003", "the body compares the word of the time with 3, before 0x171"),
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        at = address - TEXT
        if data[at] != 0xE8 or address + 5 + relative(data, at + 1) != target:
            bad.append(f"{address:#x} {what}")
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
    # Each anchor must be able to fail: change its last byte.
    offsets = [address - TEXT + 4 for address in CALLS]
    offsets += [address - TEXT + len(want) // 2 - 1 for address, (want, _) in CODE.items()]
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
