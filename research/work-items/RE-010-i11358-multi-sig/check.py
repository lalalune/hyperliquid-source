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
    0x5B3C490: (0x5921E20, "each action resolves its signer in 0x5921e20"),
    0x5921EA3: (0x4D90EE0, "a multiSig goes to 0x4d90ee0"),
    0x5921F1F: (0x4D907C0, "other actions go to 0x4d907c0"),
}
CODE = {
    0x5921E41: ("817e10ba000000", "the tag of multiSig is 0xba"),
    0x5921ED2: ("3da20100000f85bb010000", "an error of 0x4d90ee0 ..."),
    0x5921F44: ("3da20100000f85aa010000", "... and one of 0x4d907c0 ..."),
    0x5922157: ("668903", "... are both written as the result"),
    0x4D90F10: ("41813eba000000", "a multiSig in a multiSig ..."),
    0x4D90F19: ("66c7032101", "... gives 0x121"),
    0x4D90F20: ("488b842408020000", "the key that signed ..."),
    0x4D90F56: ("66c7032b01", "... has to be the outer signer, else 0x12b"),
    0x4D90F9C: ("ff15be687501", "the class of the inner action (slot 0x64e7860) ..."),
    0x4D90FA2: ("24063c02", "... has to be 2 or 3, else 0x121"),
    0x4D90FD8: ("4c8bb818400000", "the account is looked up in multi_sig_tracker (+0x4018)"),
    0x4D910FB: ("66c7032301", "0x123 if it is not there"),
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
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(CALLS) + len(CODE)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
