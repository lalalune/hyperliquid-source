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
    0x2C09353: (0x2C77BB0, "arm 53 (convertToMultiSigUser) runs 0x2c77bb0"),
    0x4D9118C: (0x4D907C0, "the outer key is resolved as for any action (0x5b)"),
    0x4D911E7: (0x51D19B0, "and has to be a member of the row (else 0x12b)"),
}
CODE = {
    0x2C77BD6: ("488b86d0070000", "the account is looked for on each perpetual DEX ..."),
    0x2C77CD5: ("498b9e00040000", "... and among spot users"),
    0x2C77E45: ("66c7032701", "0x127 if it is not there"),
    0x2C77D40: ("803e00", "no signers ..."),
    0x2C77DD5: ("4881c618400000", "... take it out of multi_sig_tracker (+0x4018) ..."),
    0x2C77DFF: ("ff152bfb8603", "... with 0x3bf12b0 (slot 0x64e7930)"),
    0x3BF153D: ("66b82701", "0x3bf12b0 gives 0x127 if it is not in the tracker"),
    0x2C78567: ("66b82801", "0x128 for a member that is not a user"),
    0x2C7832F: ("498b8424200a0000", "the vaults (+0xa18) ..."),
    0x2C78403: ("498b8424b03c0000", "... and the sub-accounts (+0x3ca0) ..."),
    0x2C78496: ("66b82901", "... give 0x129"),
    0x2C77ED1: ("f3410f6f07", "the account itself as a member ..."),
    0x2C785C8: ("66b82a01", "... gives 0x12a"),
    0x2C78570: ("4981c418400000", "then the tracker ..."),
    0x2C785C0: ("ff1552f98603", "... takes the signers with 0x3bf1740 (slot 0x64e7f18)"),
    0x3BF1760: ("498d70ff", "threshold - 1 ..."),
    0x3BF1764: ("66ba2201", "... not below the count gives 0x122"),
    0x3BF1771: ("4883f80a", "more than 10 members ..."),
    0x3BF176D: ("66ba2601", "... give 0x126"),
    0x3BF1673: ("66b8a201", "0x3bf12b0 succeeds"),
    0x4D910FB: ("66c7032301", "a multiSig: 0x123 if its user is not in the tracker"),
    0x4D9112B: ("488b8178090000", "then the count of Locus ust (+0x968) ..."),
    0x4D91145: ("4c8da968090000", "... whose rows the outer key is looked for in ..."),
    0x4D9122F: ("f30f6f4048", "... (a single row: the address at +0x48) ..."),
    0x4D9125F: ("66c7032c01", "... else 0x12c"),
    0x4D91210: ("4883f90a", "more than 10 signatures ..."),
    0x4D9121A: ("66c7035801", "... give 0x158"),
    0x4D9150A: ("66c7032d01", "a signature by no member gives 0x12d"),
    0x4D914FA: ("493b4718", "fewer members than the threshold (+0x18) ..."),
    0x4D91500: ("66c7032501", "... give 0x125"),
}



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
