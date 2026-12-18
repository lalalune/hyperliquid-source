#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CALLS = {
    0x592216F: (0x4554610, "the account is looked up in the tracker at +0x4018"),
    0x59221B8: (0x4716B00, "then the key among agents (+0x3b80)"),
    0x59221F7: (0x55FFA50, "then the account in the rows that 0x55ffa50 reads"),
    0x5481309: (0x5677130, "slot 35 of the state, multi_sig_tracker, is written from +0x4018"),
    0x3C43D0D: (0x3D2D830, "SpotMeta writes its field at +0x308"),
    0x28CDBB6: (0x2C56810, "the vote-global arm sets a flag of a row of ta2"),
    0x2C51B96: (0x2C57E90, "the arm Y of 0x2913750 reads ta2 with an address"),
}
CODE = {
    0x5921F79: ("31c0493b842418400000", "the tracker at +0x4018 has two forms"),
    0x592215F: ("498dbc2418400000", "the account in the tracker ..."),
    0x5922174: ("a8017554", "... if it is not there, nothing more"),
    0x59221A8: ("498dbc24803b0000", "agent_to_user at +0x3b80, with the key"),
    0x59221C2: ("66c7032401", "0x124 if the key is not an agent"),
    0x5922200: ("66c7038100", "0x81 if 0x55ffa50 finds the account"),
    0x54812FC: ("498d9718400000", "slot 35 reads +0x4018"),
    0x55FFA5C: ("488b8798030000", "0x55ffa50 reads +0x398"),
    0x55FFADA: ("4869c9a8000000", "rows of 0xa8 bytes"),
    0x55FFB54: ("f30f6f4978", "the address at +0x78 of a row"),
    0x5480B4E: ("498db780000000", "SpotClearinghouse (scl) is at +0x80"),
    0x3C43D03: ("488db308030000", "the field at +0x308 of SpotMeta, which is at +0x10 of scl"),
    0x3D2D838: ("488d351ec1a8fc", "has the key at 0x7b995d ..."),
    0x3D2D83F: ("ba03000000", "... of three bytes"),
    0x28CDB9B: ("493b9424b8000000", "the key is a token below the count at +0xb8 ..."),
    0x28D1115: ("66c74500fa00", "... else 0xfa"),
    0x2C56821: ("4c8bbe98030000", "0x2c56810 reads +0x398"),
    0x2C568FF: ("4869caa8000000", "a row of 0xa8 bytes ..."),
    0x2C5683B: ("66be0101", "0x101 if no row has the key"),
    0x2C5691A: ("888898000000", "the flag at +0x98 of the 0xa0 bytes after the key"),
    0x2C56920: ("66bea201", "0x1a2, success"),
    0x2C58021: ("498b8698030000", "0x2c57e90 reads +0x398 ..."),
    0x2C58060: ("6641c7076601", "... and can give 0x166"),
}
KEY = (0x7B995D, b"ta2")


def check(data, at) -> list[str]:
    bad = []
    for address, (target, what) in CALLS.items():
        o = at(address)
        if data[o] != 0xE8 or address + 5 + struct.unpack_from("<i", data, o + 1)[0] != target:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if bytes(data[at(address) :][: len(want)]) != want:
            bad.append(f"{address:#x} {what}")
    if bytes(data[at(KEY[0]) :][:3]) != KEY[1]:
        bad.append("the key of SpotMeta +0x308 is not ta2")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    if bad := check(data, at):
        sys.exit("\n".join(bad))
    offsets = [at(address) + 4 for address in CALLS]
    offsets += [at(address) + len(want) // 2 - 1 for address, (want, _) in CODE.items()]
    offsets += [at(KEY[0]) + 2]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(CALLS) + len(CODE) + 1} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
