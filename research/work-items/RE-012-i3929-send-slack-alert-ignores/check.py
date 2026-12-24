#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert ignore-rule README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Instruction bytes. A branch or RIP-relative operand is named by the address it reaches.
# The operand is the last 4 bytes, or the last byte for the short jumps (width 1).
CODE = {
    # Handler 0x1509b70: the first gate entry, then the tracker error word.
    0x1509C3A: ("e8", 0x15550F0, 4, "first gate entry"),
    0x1509EB0: ("49837c247800", None, 4, "ignore tracker error word +0x78 tested"),
    0x1509EBE: ("0f84", 0x1509F5E, 4, "no error: straight to the matcher"),
    0x1509F08: ("488d05", 0x443C67, 4, "Last load of FileModTimeTracker failed"),
    0x1509F58: ("ff15", 0x64E0B18, 4, "nested report through the sink"),
    # The matcher call: rules from +0x50/+0x58, result kept at rsp+0xe.
    0x1509F5E: ("498b7c2450", None, 4, "rules pointer +0x50"),
    0x1509F63: ("498b742458", None, 4, "rules length +0x58"),
    0x1509F76: ("ff15", 0x64E0AF8, 4, "matcher"),
    0x1509F7C: ("8844240e", None, 4, "ignored flag saved"),
    # Both record paths reload the flag; a set flag skips to the ignored branch.
    0x150A079: ("0fb654240e", None, 4, "flag reload (existing record)"),
    0x150A07E: ("e9", 0x150A18F, 4, "join"),
    0x150A17A: ("0fb654240e", None, 4, "flag reload (new record)"),
    0x150A1B8: ("4008d5", None, 4, "or with the forced flag"),
    0x150A1C0: ("0f85", 0x150A399, 4, "set: to the ignored test"),
    0x150A394: ("0fb654240e", None, 4, "flag reload (not ignored)"),
    0x150A399: ("84d2", None, 4, "ignored flag tested"),
    0x150A39B: ("74", 0x150A3F2, 1, "clear: the reporting path"),
    # Ignored: the gate entry again; both outcomes end at the silent exit.
    0x150A3B2: ("e8", 0x15550F0, 4, "gate entry"),
    0x150A3BC: ("80f902", None, 4, "entry tag 2 tested"),
    0x150A3BF: ("0f85", 0x150A7A0, 4, "vacant: insert"),
    0x150A3D7: ("807c240f00", None, 4, "first gate result tested"),
    0x150A3DC: ("0f85", 0x150A8D5, 4, "set: reset one timer"),
    0x150A3ED: ("e9", 0x150A8F1, 4, "otherwise: silent exit"),
    0x150A818: ("0f89", 0x150AB0E, 4, "insert probe: group 0 rescan"),
    0x150AB21: ("e9", 0x150A81E, 4, "rescan joins"),
    0x150AAC0: ("0f85", 0x150A800, 4, "insert probe loop joins"),
    0x150A8CA: ("807c240f00", None, 4, "first gate result tested"),
    0x150A8CF: ("0f84", 0x150A3E2, 4, "clear: other timer reset"),
    0x150A8DC: ("eb", 0x150A8F1, 1, "silent exit"),
    0x150A8F1: ("48b80000000000000080", None, 4, "i64::MIN"),
    0x150A8FB: ("49894500", None, 4, "stored as the result word"),
    # The initializer and reload both read the tracker through read_typed.
    0x154A535: ("e8", 0x15039E0, 4, "crit_msg_ignore initializer read"),
    0x1549B79: ("e8", 0x15039E0, 4, "crit_msg_ignore reload read"),
    # The timestamp reader binds chrono's 18 NaiveDateTime items.
    0x1571285: ("4c8d05", 0x6405668, 4, "items start"),
    0x157128C: ("4c8d0d", 0x6405818, 4, "items end"),
    0x157129B: ("e8", 0x1620BE0, 4, "chrono parse"),
}

DATA = {
    0x443C67: b"(Last load of FileModTimeTracker failed: \xc0\x00",
    0x465AF8: b"Ignoreuntil",
}

SLOTS = {
    0x64E0AF8: 0x1507F10,  # matcher
    0x64E0B18: 0x150B310,  # critical-message sink
}

FDES = [0x1509B70, 0x1507F10, 0x15550F0, 0x15039E0, 0x15711C0, 0x154A360]


def check(data, at, slots) -> list[str]:
    bad = []
    for address, (want, target, width, what) in CODE.items():
        want = bytes.fromhex(want)
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"{address:#x} {what}")
        elif target is not None:
            rel = struct.unpack_from("<b" if width == 1 else "<i", data, o + len(want))[0]
            if address + len(want) + width + rel != target:
                bad.append(f"{address:#x} {what} does not reach {target:#x}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    for start in FDES:
        image.exact_fde(start)
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    # Each control changes one byte (or one relocation) and must be reported once.
    offsets = []
    for address, (want, target, width, _) in CODE.items():
        offsets.append(at(address) + len(want) // 2 - 1)
        if target is not None:
            offsets.append(at(address) + len(want) // 2)
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    print(
        f"{len(CODE)} instruction anchors, {len(DATA)} data strings, {len(SLOTS)} slots and "
        f"{len(FDES)} FDE starts match; {len(offsets)} changed bytes and {len(SLOTS)} moved slots "
        f"are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
