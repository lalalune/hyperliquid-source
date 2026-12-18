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
    0x2BFDEA2: (0x2BFC4E0, "0x2bfd360 looks for a token that pays the fee"),
    0x2BFFF48: (0x2BFC4E0, "and again on its other path"),
    0x2BFCAA1: (0x4217E60, "the fee in a token"),
    0x2BFC74B: (0x3D71740, "the tokens of the map with status 0"),
    0x3C43CE8: (0x3D2C6A0, "SpotMeta writes the field at +0x2e8"),
}
CODE = {
    0x2BFC4F7: ("4885c90f84bc000000", "no fee ..."),
    0x2BFC5C5: ("6641c706a201", "... is a success that pays nothing"),
    0x2BFC521: ("488dbe78030000", "the state at +0x378 (SpotMeta +0x2e8)"),
    0x2BFC618: ("803e00747e", "status 0 of the token sent: it pays alone"),
    0x2BFC785: ("488d0df21aa1fd", "the text of 0x105 ..."),
    0x2BFC8B8: ("6641c7060501", "... 0x105 if no token can pay"),
    0x2BFC90E: ("496bcd64", "the fee times 100"),
    0x2BFCA75: ("803e010f84", "a token tried with status 1 is an error"),
    0x3D717CD: ("803a00", "0x3d71740 keeps the tokens with status 0 ..."),
    0x3D7180F: ("807a0800", "... in both forms of the map"),
    0x2BFC766: ("400f93c6", "whether the fee is 1,000,000 or more"),
    0x2BFCAB9: ("483bac2450010000", "the token sent also needs the amount"),
    0x2BFCB17: ("ff1583998e03", "hold and need within the spot total (slot 0x64e64a0)"),
    0x2BFCD50: ("41c6460801", "kind 1: the spot balance pays ..."),
    0x2BFCD5E: ("49896e10", "... in this token"),
    0x2BFCB2C: ("48b9c3f5285c8fc2f528", "else the fee over 100, rounded up ..."),
    0x2BFCBB0: ("48b80000000000000080", "... from a perpetual DEX of one form ..."),
    0x2BFCBC3: ("49396f58", "... whose collateral is this token ..."),
    0x2BFCBED: ("ff1585848e03", "... if what can leave it (slot 0x64e5078) is enough"),
    0x2BFCCA6: ("c6410802", "kind 2: that DEX pays"),
    0x2BFCE0F: ("488d059ad285fd", "the text USDC for token 0 alone"),
    0x2BFCDEC: ("4869c058010000", "else the name of the one token tried"),
    0x2BFCA86: ("ff15dca68e03", "a SpotMeta function (slot 0x64e7168) ..."),
    0x2BFC7AD: ("498d8790000000", "... of SpotMeta, at +0x90"),
    0x3C43CDE: ("488db3e8020000", "SpotMeta +0x2e8 ..."),
    0x3D2C6A8: ("488d3599d2a8fc", "... has the key at 0x7b9948 ..."),
    0x3D2C6AF: ("ba15000000", "... of 21 bytes"),
}
KEY = (0x7B9948, b"quote_token_to_status")
TEXT = (0x60E27E, b"quote token (e.g., 1 USDC or USDT)")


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
    for address, text in (KEY, TEXT):
        if bytes(data[at(address) :][: len(text)]) != text:
            bad.append(f"{address:#x} {text.decode()}")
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
    offsets += [at(address) + len(text) - 1 for address, text in (KEY, TEXT)]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(CALLS) + len(CODE) + 2} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
