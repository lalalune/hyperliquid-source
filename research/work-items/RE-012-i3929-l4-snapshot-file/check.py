#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset. .rodata has no difference.

CODE = {
    0x23DCD9A: ("488d8ea8000000", "first side is the book half at +0xa8"),
    0x23DCDAE: ("498d8fc8000000", "second side is the book half at +0xc8"),
    0x22EF6E0: ("e8cbc20e00", "each resting order goes to 0x23db9b0"),
    0x23DBB21: ("b806000000", "price decimals are 6 - size decimals"),
    0x23DBB78: ("837c2430027350", "order type tag below 2 selects N/A"),
    0x23DBBA0: ("c640024166c7004e2f", "N/A"),
    0x23DBBF0: ("48b85472696767657265", "Triggere(d)"),
    0x23DBA9A: ("410fb684240d010000", "tif is order +0x10d"),
    0x23DBDB6: ("418887a5000000", "tif goes to row +0xa5"),
    0x23DBD71: ("49c7878000000000000000", "triggerPx is 0.0"),
    0x44970A1: ("c6400474c7004c696d69", "Limit"),
    0x260CE16: ("80fb05", "tif tag 5"),
    0x260CE33: ("c704016e756c6c", "is null"),
    0x26A6C81: ("803f01", "side byte 1 is A"),
    0x44A6220: ("41807c06ff30", "trailing 0 is removed"),
    0x44A6236: ("6641817c06fe2e30", "but not after the point"),
    0x44A625F: ("41813e2d302e30", "-0.0 is replaced"),
    0x22B631F: ("807c240f00", "row holds the user when requested"),
}
DATA = {
    # Placeholder with flags 0x70000020 (fill ' ', precision set), precision 10.
    0x459898: (bytes.fromhex("c5200000700a0000"), "{:.10}"),
    0x7CF5B0: (struct.pack("<i", 0x4497087 - 0x7CF5B0), "order type 0 is Limit"),
    0x455D40: (b"0123456789abcdef", "lower case hex digits"),
}
# In tag order.
TIFS = ["Alo", "Ioc", "Gtc", "FrontendMarket", "LiquidationMarket"]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in DATA.items():
        if data[address :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for tag, name in enumerate(TIFS):
        # Each arm of the jump table is `lea rsi, [rip + name]`.
        arm = 0x5F004C + struct.unpack_from("<i", data, 0x5F004C + 4 * tag)[0]
        code = data[arm - TEXT :][:7]
        text = arm + 7 + struct.unpack("<i", code[3:])[0]
        if code[:3] != b"\x48\x8d\x35" or data[text :][: len(name)] != name.encode():
            bad.append(f"tif {tag} {name}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail.
    offsets = [a - TEXT for a in CODE] + list(DATA)
    offsets += [0x5F004C + 4 * i for i in range(len(TIFS))]
    for offset in offsets:
        changed = bytearray(data)
        changed[offset] ^= 1
        if len(check(changed)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
    print(f"{len(offsets)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
