#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert acknowledgement README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

import capstone
from capstone import x86

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Instruction bytes. A branch or RIP-relative operand is named by the address it reaches.
# The operand is the last 4 bytes, or the last byte for the short jumps (width 1).
CODE = {
    # State default 0x150c020: the two tracker loaders, then the ack tracker copied to +0x90..+0xf0.
    0x150C035: ("e8", 0x154A360, 4, "crit_msg_ignore loader"),
    0x150C046: ("e8", 0x1549E20, 4, "bug_alert_ack loader"),
    0x150C0C2: ("0f118390000000", None, 4, "ack tracker word +0x90"),
    0x150C0F5: ("0f1183e0000000", None, 4, "ack tracker word +0xe0"),
    # Ack loader 0x1549e20: name, default writer, typed read, Ok and Err exits.
    0x1549E77: ("488d0d", 0x63FBF70, 4, "bug_alert_ack name"),
    0x1549F3D: ("e8", 0x1504330, 4, "default writer (not a regular file)"),
    0x1549FF5: ("e8", 0x1503670, 4, "read_typed BugAlertAcks"),
    0x154A00A: ("71", 0x154A021, 1, "Ok: no overflow on neg"),
    0x154A06E: ("0f85", 0x154A16B, 4, "Ok: store the decoded list"),
    0x154A1A6: ("48c7434800000000", None, 4, "Ok: error word +0x48 cleared"),
    0x154A0B0: ("488d05", 0x43DC01, 4, "Err: could not load file, using default value"),
    0x154A100: ("ff15", 0x64E0B18, 4, "Err: the report goes to the sink"),
    # read_typed 0x1503670: text branch and the binary name.
    0x150388B: ("e8", 0x1574D70, 4, "text branch serde_json reader"),
    0x150392D: ("488d15", 0x4659CB, 4, "BugAlertAcks name (binary branch)"),
    0x1574DC5: ("e8", 0x1595F40, 4, "array reader, 40-byte BugAlertAck elements"),
    # Lock holder 0x1544990: initializer through the object, then the handler with the value.
    0x15449BE: ("4d8d6550", None, 4, "value = object + 0x50"),
    0x15449CF: ("41ff5500", None, 4, "initializer *object"),
    0x1544A50: ("4c89e6", None, 4, "value passed as rsi"),
    0x1544A59: ("e8", 0x1509B70, 4, "handler"),
}

DATA = {
    0x43DC01: b"1could not load file, using default value. Error: \xc0\x00",
    0x4659CB: b"BugAlertAcks",
    0x465B03: b"BugAlertAck",
}

SLOTS = {
    0x64E0B18: 0x150B310,  # critical-message sink
}

# Bodies that run between the state initializer and the silent exit on a Local chain.
SCANNED = [0x1544990, 0x1509B70, 0x150B310, 0x154BEC0]
# Positive control: the initializer writes the ack range, so the scan must see it there.
CONTROL = 0x150C020
ACK_RANGE = range(0x90, 0xF0)

FDES = SCANNED + [CONTROL, 0x1549E20, 0x154A360, 0x1503670, 0x1574D70, 0x1595F40]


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


def ack_range_operands(data, at, start, end):
    """Memory operands off a non-stack, non-RIP base whose displacement is in the ack range."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    hits, count, cursor = [], 0, start
    for insn in md.disasm(bytes(data[at(start) : at(end)]), start):
        count += 1
        cursor = insn.address + insn.size
        for op in insn.operands:
            if op.type != x86.X86_OP_MEM:
                continue
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            if base in (None, "rsp", "rip"):
                continue
            if op.mem.disp in ACK_RANGE:
                hits.append(f"{insn.address:#x} {insn.mnemonic} {insn.op_str}")
    if cursor != end:
        raise SystemExit(f"{start:#x}: decoding stopped at {cursor:#x}, before {end:#x}")
    return count, hits


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    extents = {start: image.exact_fde(start) for start in FDES}
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    for start in SCANNED:
        end = extents[start][1]
        count, hits = ack_range_operands(data, at, start, end)
        if hits:
            sys.exit(f"{start:#x} addresses the ack range: {hits}")
        print(f"FDE [{start:#x},{end:#x}) {count} instructions: no +0x90..+0xef operand off a non-stack base")
    count, hits = ack_range_operands(data, at, CONTROL, extents[CONTROL][1])
    print(f"control FDE {CONTROL:#x} {count} instructions: {len(hits)} ack-range operands")
    for hit in hits:
        print(f"  {hit}")
    if len(hits) != 6:
        sys.exit("the control does not show the six ack tracker stores")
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
    # A scan control: an injected `mov rax, [rbx+0x98]` in the handler must be found.
    planted = bytearray(data)
    o = at(0x1509B81)
    planted[o : o + 9] = bytes.fromhex("488b83980000009090")
    _, hits = ack_range_operands(planted, at, 0x1509B70, extents[0x1509B70][1])
    if len(hits) != 1:
        sys.exit("a planted ack-range load was not found")
    print(
        f"{len(CODE)} instruction anchors, {len(DATA)} data strings, {len(SLOTS)} slot and "
        f"{len(FDES)} FDE starts match; {len(offsets)} changed bytes, {len(SLOTS)} moved slot and "
        f"1 planted load are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
