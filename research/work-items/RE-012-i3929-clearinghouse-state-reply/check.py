#!/usr/bin/env python3
"""Check the node #115 bytes behind the README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

TARGET = pathlib.Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT = 0x1000  # .text address minus file offset.

# Calls through a pointer, whose value is in a relocation.
SLOTS = {
    0x2B92000: ("4c8b25", 0x64E6D20, 0x3BEB980, "the totals, called three times"),
    0x2B9207B: ("ff15", 0x64E5078, 0x446BDD0, "the amount that can be withdrawn"),
    0x2F06639: ("ff15", 0x64E8BB0, 0x3BEB700, "what a position has above its margin"),
}
CODE = {
    0x2B91FEA: ("488d2d8fba9603", "an empty account"),
    0x2B91FF1: ("480f45e8", "unless the user has one"),
    0x2B92012: ("ba01000000", "first with isolated positions"),
    0x2B92017: ("b901000000", "and the margin of the leverage"),
    0x2B92031: ("31d2", "then without them"),
    0x2B92033: ("b901000000", "and the same margin"),
    0x2B9204D: ("31d2", "again without them"),
    0x2B9204F: ("b902000000", "and the maintenance margin"),
    0x2F06634: ("b902000000", "which also decides the liquidation price"),
}
# Members in the order of the writers.
NAMES = {
    0x2F13CE7: "accountValue",
    0x2F13D18: "totalNtlPos",
    0x2F13D42: "totalRawUsd",
    0x2F13D68: "totalMarginUsed",
    0x2F13FEB: "marginSummary",
    0x2F14019: "crossMarginSummary",
    0x2F14047: "crossMaintenanceMarginUsed",
    0x2F14075: "withdrawable",
    0x2F140B1: "time",
    0x2F06B6B: "coin",
    0x2F06B99: "szi",
    0x2F06BC7: "leverage",
    0x2F06BF1: "entryPx",
    0x2F06C22: "positionValue",
    0x2F06C50: "unrealizedPnl",
    0x2F06C7E: "returnOnEquity",
    0x2F06CAC: "liquidationPx",
    0x2F06CD6: "marginUsed",
    0x2F071E8: "maxLeverage",
    0x2F070E8: "cumFunding",
}


def relative(data: bytes, at: int) -> int:
    return struct.unpack_from("<i", data, at)[0]


def check(data: bytes) -> list[str]:
    bad = []
    for address, (opcode, slot, target, what) in SLOTS.items():
        at, opcode = address - TEXT, bytes.fromhex(opcode)
        end = at + len(opcode)
        row = struct.pack("<QQq", slot, 8, target)
        if data[at:end] != opcode or address + len(opcode) + 4 + relative(data, end) != slot:
            bad.append(f"{address:#x} {what}")
        elif row not in data[:0x200000]:
            bad.append(f"{slot:#x} {what}")
    for address, (want, what) in CODE.items():
        at, want = address - TEXT, bytes.fromhex(want)
        if data[at : at + len(want)] != want:
            bad.append(f"{address:#x} {what}")
    for address, name in NAMES.items():
        at = address - TEXT
        # `lea` of a string, which is at the same offset in the file.
        text = address + 7 + relative(data, at + 3)
        if data[at + 1] != 0x8D or data[text : text + len(name)] != name.encode():
            bad.append(f"{address:#x} {name}")
    return bad


def main() -> int:
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    if bad := check(data):
        sys.exit("\n".join(bad))
    # Each anchor must be able to fail, and so must each relocation.
    offsets = [address - TEXT + 1 for address in [*SLOTS, *CODE, *NAMES]]
    offsets += [data.index(struct.pack("<QQ", slot, 8)) + 16 for _, slot, _, _ in SLOTS.values()]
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
