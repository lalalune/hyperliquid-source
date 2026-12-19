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

# Command dispatch: table base 0x60411c, index 3 (tag 5) -> the send-signed-action case.
TABLE, INDEX, CASE = 0x60411C, 3, 0x2AE50D4

# Instruction bytes. A RIP-relative or direct-call operand is named by the address it reaches.
CODE = {
    # The case.
    0x2AE5128: ("ff15", 0x64E73D8, "the wallet loader into executor +0x238"),
    0x2AE512E: ("488bb328020000", None, "action text pointer +0x228 ..."),
    0x2AE5135: ("488b9330020000", None, "... and length +0x230"),
    0x2AE5144: ("e8", 0x1D77EF0, "serde_json::from_str"),
    0x2AE5159: ("e8", 0x2AC9CB0, "the unwrap"),
    0x2AE515E: ("0fb6abe8010000", None, "the chain byte +0x1e8"),
    0x2AE5184: ("48c78424d000000000000000", None, "nonce: None"),
    0x2AE51A8: ("4c89b424d0010000", None, "the wallet at argument +0x100"),
    0x2AE51B0: ("c68424d801000000", None, "vault_address: None at argument +0x108"),
    0x2AE51B8: ("4088ac24ed010000", None, "the chain byte at argument +0x11d"),
    0x2AE51D0: ("ff15", 0x64E6C60, "the request builder"),
    0x2AE51EC: ("ba68010000", None, "a 0x168-byte result moved to +0x2d0"),
    0x2AE5214: ("e8", 0x2AE7FD0, "polled (state 5)"),
    0x2AE5229: ("e8", 0x2AC25F0, "dropped"),
    # serde_json::from_str::<Action> 0x1d77ef0.
    0x1D77F3E: ("e8", 0x2BD34F0, "the Action reader"),
    0x1D77F43: ("813be2000000", None, "Err is tag 0xe2"),
    0x1D77FB8: ("48c744245816000000", None, "trailing characters: code 0x16"),
    # The unwrap 0x2ac9cb0.
    0x2AC9CB5: ("813ee2000000", None, "Err is tag 0xe2"),
    0x2AC9CD6: ("488d3d", 0x605CD4, "'could not parse action' ..."),
    0x2AC9CF0: ("be16000000", None, "... of 22 bytes"),
    0x2AC9CDD: ("488d0d", 0x64473C8, "the error Debug vtable"),
    0x2AC9CE4: ("4c8d05", 0x6447D28, "the Location"),
    0x2AC9CF5: ("ff15", 0x64DF6A0, "core::result::unwrap_failed"),
    # The request builder 0x38d9c60.
    0x38D9C77: ("0fb6ae1d010000", None, "chain byte from argument +0x11d"),
    0x38D9C98: ("4d8bbe00010000", None, "wallet from argument +0x100"),
    0x38D9C9F: ("41833e01", None, "Some(nonce) is tag 1"),
    0x38D9CB0: ("ff15", 0x64E0A68, "otherwise the nonce source"),
    0x38D9CBE: ("e8", 0x36C3000, "Action::is_not_exempt"),
    0x38D9CDD: ("ff15", 0x64E0990, "the clock"),
    0x38D9D98: ("4981c430750000", None, "expiry: now + 30000 ms"),
    0x38D9E07: ("ff15", 0x64E8ED0, "the signer"),
    0x38D9E83: ("4c89ab48010000", None, "nonce at result +0x148"),
    0x38D9E7C: ("c6836501000000", None, "state byte 0 at +0x165"),
    # The nonce source 0x15064f0.
    0x150650A: ("f0480fc11d", 0x64EFCF0, "fetch_add on the LazyLock counter"),
    0x15065CA: ("482d206cfbff", None, "saturating add of 300000 ms ..."),
    0x15065D5: ("4881c1e0930400", None, "... in both arms"),
    0x15065E7: ("4c39f0", None, "compared with the clock"),
    0x150661A: ("f0480fb10d", 0x64EFCF0, "compare-exchange to max(counter, clock)"),
    0x1506638: ("f0480fc11d", 0x64EFCF0, "second fetch_add"),
    0x150BF19: ("ff15", 0x64E0990, "the counter starts at the clock"),
    # Action::is_not_exempt 0x36c3000.
    0x36C3003: ("482d86000000", None, "tag - 0x86"),
    0x36C3014: ("488d15", 0x79ACD0, "the 92-entry table"),
    # The signer 0x36c5350.
    0x36C5372: ("488d05", 0x79B290, "the 92-entry table"),
    0x36C5382: ("0fb6d2", None, "the L1 pad keeps the chain byte"),
    0x36C5388: ("e8", 0x36AAF10, "the L1 route"),
    0x36C562C: ("803c2400", None, "an arm record with byte 0 zero falls back"),
    # The L1 route 0x36aaf10.
    0x36AAF2A: ("e8", 0x36AA9A0, "connection ID"),
    0x36AAF37: ("e8", 0x46E1CB0, "Agent digest"),
    0x36AAF5F: ("ff15", 0x64E1390, "the wallet signs the digest"),
    # The wallet signer 0x1588750.
    0x15887A3: ("e8", 0x15F7D90, "the recoverable signature"),
    0x1588861: ("4180c61b", None, "v = recovery id + 27 ..."),
    0x15888BC: ("44887340", None, "... at +0x40"),
}

SLOTS = {
    0x64E73D8: 0x564A410,  # wallet loader
    0x64E6C60: 0x38D9C60,  # request builder
    0x64E0A68: 0x15064F0,  # nonce source
    0x64E0990: 0x1629690,  # chrono Utc::now
    0x64E8ED0: 0x36C5350,  # signer
    0x64E1390: 0x1588750,  # wallet sign_hash
    0x64EFCF0: 0x150BF10,  # LazyLock initializer
    0x6447D28: 0x436A23,  # Location file
}

TEXT = {
    0x605CD4: b"could not parse action",
    0x436A23: b"node/src/hl_node.rs",
    0x6447D30: struct.pack("<QII", 19, 214, 56),
}

# Tables of i32 offsets from their base: entries that return false (0x36c3000)
# and entries that leave the L1 pad (0x36c5350).
TRUE, FALSE, PAD = 0x36C3024, 0x36C3025, 0x36C5382
EXEMPT = [1, 11, 29, 34, 40, 48, 49, 50, 51, 53, 54, 61, 62, 63, 69, 73, 75, 76, 77, 85]
ARMS = sorted(EXEMPT + [52])
# The arm head each of the 21 entries selects; every other entry selects the pad.
ARM_HEADS = {
    1: 0x36C547D, 11: 0x36C555D, 29: 0x36C557D, 34: 0x36C55BA, 40: 0x36C549D, 48: 0x36C54FD,
    49: 0x36C541D, 50: 0x36C55D7, 51: 0x36C53FD, 52: 0x36C545D, 53: 0x36C54DD, 54: 0x36C54BD,
    61: 0x36C53BD, 62: 0x36C539D, 63: 0x36C551D, 69: 0x36C553D, 73: 0x36C559D, 75: 0x36C543D,
    76: 0x36C5611, 77: 0x36C55F4, 85: 0x36C53DD,
}
TABLES = {0x79ACD0: "exempt", 0x79B290: "arms"}

FDES = [0x2AE41E0, 0x1D77EF0, 0x2AC9CB0, 0x38D9C60, 0x15064F0, 0x150BF10, 0x36C3000, 0x36C5350, 0x36AAF10, 0x1588750]


def table(data, at, base):
    o = at(base)
    return [base + struct.unpack_from("<i", data, o + 4 * i)[0] for i in range(92)]


def check(data, at, slots) -> list[str]:
    bad = []
    entry = struct.unpack_from("<i", data, at(TABLE) + 4 * INDEX)[0]
    if TABLE + entry != CASE:
        bad.append(f"table {TABLE:#x}[{INDEX}] does not reach {CASE:#x}")
    for address, (want, target, what) in CODE.items():
        want = bytes.fromhex(want)
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"{address:#x} {what}")
        elif target is not None:
            size = len(want) + 4
            if address + size + struct.unpack_from("<i", data, o + len(want))[0] != target:
                bad.append(f"{address:#x} {what} does not reach {target:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    for address, want in TEXT.items():
        if bytes(data[at(address) :][: len(want)]) != want:
            bad.append(f"text at {address:#x}")
    exempt = table(data, at, 0x79ACD0)
    if exempt != [FALSE if i in EXEMPT else TRUE for i in range(92)]:
        bad.append("is_not_exempt table")
    arms = table(data, at, 0x79B290)
    if arms != [ARM_HEADS.get(i, PAD) for i in range(92)]:
        bad.append("signer table")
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
    offsets = [at(TABLE) + 4 * INDEX]
    for address, (want, target, _) in CODE.items():
        offsets.append(at(address) + len(want) // 2 - 1)
        if target is not None:
            offsets.append(at(address) + len(want) // 2)
    offsets += [at(address) + len(want) - 1 for address, want in TEXT.items()]
    offsets += [at(base) + 4 * i for base in TABLES for i in range(92)]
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
        f"dispatch entry, {len(CODE)} instruction anchors, {len(SLOTS)} slots, {len(TEXT)} data items, "
        f"2 x 92 table entries ({len(EXEMPT)} exempt, {len(ARMS)} signer arms) and {len(FDES)} FDE starts match; "
        f"{len(offsets)} changed bytes and {len(SLOTS)} moved slots are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
