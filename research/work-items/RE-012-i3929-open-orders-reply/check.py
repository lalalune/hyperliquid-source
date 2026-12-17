#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset. .rodata has no difference.

# Key references in the two row writers, in writing order: (lea address, key).
# The oid, tif and cloid keys are in helpers that the writers call.
OPEN = [
    (0x2F143EB, "coin"), (0x2F14419, "side"), (0x2F14444, "limitPx"), (0x2F1446F, "sz"),
    (0x2F160C8, "oid"), (0x2F144AF, "timestamp"), (0x2F144DA, "origSz"),
    (0x2F14506, "reduceOnly"), (0x2F15F08, "cloid"),
]
FRONTEND = [
    (0x2F157C7, "coin"), (0x2F157FB, "side"), (0x2F15829, "limitPx"), (0x2F15857, "sz"),
    (0x2F1589C, "timestamp"), (0x2F158CA, "triggerCondition"), (0x2F158FB, "isTrigger"),
    (0x2F1592C, "triggerPx"), (0x2F1595A, "children"), (0x2F1598B, "isPositionTpsl"),
    (0x2F159BC, "reduceOnly"), (0x2F159EA, "orderType"), (0x2F15A17, "origSz"),
    (0x2F15F48, "tif"),
]
CALLS = {
    0x2EFE951: (0x2EAEEA0, "openOrders body writes an array"),
    0x2EAEEE1: (0x2F143B0, "of open order rows"),
    0x2EFC391: (0x2EAD460, "frontendOpenOrders body writes an array"),
    0x2EAD4A1: (0x2F15790, "of full rows"),
    0x2F14493: (0x2F160C0, "open row oid"),
    0x2F1452E: (0x2F15F00, "open row cloid"),
    0x2F1587F: (0x2F160C0, "full row oid"),
    0x2F15A3E: (0x2F15F40, "full row tif"),
    0x2F15A57: (0x2F15F00, "full row cloid"),
    0x2A4AE04: (0x297AE90, "openOrders reader"),
    0x297AF05: (0x2B7C4B0, "openOrders uses the collector"),
    0x297AF47: (0x231DA00, "and then converts its rows"),
    0x2A3DC83: (0x2B7C4B0, "frontendOpenOrders uses the same collector"),
    0x2B7C55E: (0x2C6F300, "one DEX"),
    0x2B7C62A: (0x23477A0, "all DEXs"),
    0x236723B: (0x23DE9F0, "trigger order row"),
    0x23672FB: (0x23DB9B0, "resting order row"),
    0x2C6F6FF: (0x26D3F40, "sort"),
}
CODE = {
    0x2F143BD: ("0fb66f42", "open row cloid tag is +0x42"),
    0x2F144FB: ("803900741f", "a false reduceOnly is skipped"),
    0x2F1451F: ("4084ed7414", "an absent cloid is skipped"),
    0x2EC84BE: ("c704306e756c6c", "the full row writes null instead"),
    0x297AEAC: ("4983fc65", "dex has at most 100 bytes"),
    0x2B7C502: ("48b8414c4c5f44455853", "ALL_DEXS"),
    0x446AF81: ("4885c97468", "an empty dex is the first one"),
    0x446B011: ("66b95601", "an unknown dex is error 0x156"),
    0x26D4020: ("498b6c2470", "oid"),
    0x26D4025: ("4d8b742478", "timestamp"),
    0x26D4036: ("4d3b7424d0", "timestamps are compared first"),
    0x26D403E: ("0f44c8", "equal ones by oid"),
    0x2C6F530: ("498b9660ffffff", "the sorted rows are swapped end to end"),
    0x2F15898: ("488d4b78", "full row timestamp is +0x78"),
    0x2F1448C: ("488d7328", "open row oid is +0x28"),
}
POINTER = (0x64E4FC8, 0x2F142A0, "row conversion")


def relocation(data: bytes, slot: int) -> int:
    """File offset of the addend of the RELATIVE relocation of `slot`."""
    at = data.find(struct.pack("<QQ", slot, 8))
    if at < 0:
        sys.exit(f"no relocation for {slot:#x}")
    return at + 16


def check(data: bytes, addend: int) -> list[str]:
    bad = []
    for address, key in OPEN + FRONTEND:
        code = data[address - TEXT :][:7]
        text = address + 7 + struct.unpack("<i", code[3:])[0]
        if code[:3] != b"\x48\x8d\x35" or not data[text:].startswith(key.encode()) if text > 0 else True:
            bad.append(f"{address:#x} key {key}")
    for address, (target, what) in CALLS.items():
        code = data[address - TEXT :][:5]
        if code[0] != 0xE8 or address + 5 + struct.unpack("<i", code[1:])[0] != target:
            bad.append(f"{address:#x} {what}")
    for address, (want, what) in CODE.items():
        want = bytes.fromhex(want)
        if data[address - TEXT :][: len(want)] != want:
            bad.append(f"{address:#x} {what}")
    if struct.unpack_from("<q", data, addend)[0] != POINTER[1]:
        bad.append(f"{POINTER[0]:#x} {POINTER[2]}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    addend = relocation(data, POINTER[0])
    if bad := check(data, addend):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail.
    offsets = [a - TEXT for a, _ in OPEN + FRONTEND] + [a - TEXT for a in [*CALLS, *CODE]] + [addend]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, addend)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    print(f"{len(offsets)} anchors match, and each rejects a changed byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
