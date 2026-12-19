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

# Command dispatch: table base 0x60411c, index 7 (tag 9) -> the print-address case.
TABLE, INDEX, CASE = 0x60411C, 7, 0x2AE5286

# Instruction bytes. A RIP-relative operand is named by the address it reaches.
CODE = {
    # The print-address case.
    0x2AE528E: ("ff15", 0x64E0990, "Utc::now through its slot"),
    0x2AE52C5: ("488d05", 0x605523, "the time format ..."),
    0x2AE52D4: ("48c78424a803000016000000", None, "... of 0x16 bytes"),
    0x2AE52F8: ("ff15", 0x64E11D0, "the program label accessor"),
    0x2AE5318: ("498b4710", None, "the --key value, word 2 ..."),
    0x2AE5321: ("410f1007", None, "... and words 0 and 1"),
    0x2AE5337: ("ff15", 0x64E73D8, "the wallet loader"),
    0x2AE533D: ("0f10842450010000", None, "address bytes 0..16 at wallet +0x80 ..."),
    0x2AE534A: ("8b842460010000", None, "... and bytes 16..20"),
    0x2AE535F: ("488b05", 0x64E61C8, "the address formatter slot"),
    0x2AE536B: ("488d05", 0x43B857, "the inner template '{}'"),
    0x2AE538C: ("488d05", 0x2E41FB0, "argument 0: DelayedFormat Display"),
    0x2AE53A5: ("488d05", 0x24A7C50, "argument 1: str Display"),
    0x2AE53BE: ("488d05", 0x2600610, "argument 2: LimitedDisplay of fmt::Arguments"),
    0x2AE53CA: ("488d3d", 0x43460D, "the warning template"),
    0x2AE53D6: ("ff15", 0x64E0AE8, "std::io::_print"),
    0x2AE53DC: ("0f57c0", None, "zero ..."),
    0x2AE53EE: ("0f298424d0000000", None, "... over the first 16 bytes of the wallet"),
    # The address formatter and the 20-byte field display.
    0x4301AF9: ("488b05", 0x64E0AE0, "0x4301af0 formats through 0x150d0c0"),
    0x150D0C9: ("488b05", 0x64E0B78, "0x150d0c0 formats through H160 Debug"),
    # LimitedDisplay keeps 10000 bytes.
    0x2600619: ("48c744241010270000", None, "limit 0x2710"),
    # The address derivation 0x16a22e0.
    0x16A22F7: ("31d2", None, "uncompressed (false) ..."),
    0x16A22F9: ("ff15", 0x64E2190, "... AffinePoint to_encoded_point"),
    0x16A2307: ("83f904", None, "tag 4 (uncompressed) is required"),
    0x16A237E: ("48c784240001000088000000", None, "Keccak rate 0x88 (136 bytes) ..."),
    0x16A238A: ("66c78424080100000100", None, "... padding byte 1 (Keccak, not SHA-3)"),
    0x16A2399: ("ba40000000", None, "64 bytes of the point ..."),
    0x16A23A1: ("ff15", 0x64E0148, "... into Keccak update"),
    0x16A23C5: ("ba20000000", None, "32-byte digest ..."),
    0x16A23CD: ("ff15", 0x64E0150, "... from Keccak finalize"),
    0x16A23ED: ("8b84247c010000", None, "digest bytes 28..32 ..."),
    0x16A23F7: ("0f1084246c010000", None, "... and 12..28 form the address"),
    0x16A2433: ("488d3d", 0x47BD5C, "'invalid tag'"),
    0x16A2469: ("488d0d", 0x47BE09, "'raw public key must be 64 bytes'"),
    # The wallet loader 0x564a410.
    0x564A440: ("ff15", 0x64EBCA8, "H256 from_str"),
    0x564A4FA: ("ff15", 0x64E1388, "the address derivation"),
    0x564A58E: ("488d3d", 0x92A897, "'no wallet key provided'"),
    0x564A5B4: ("488d3d", 0x92A8AD, "'could not parse wallet key'"),
    0x564A5BB: ("488d0d", 0x64AADA0, "its FromHexError Debug vtable"),
    0x564A5F0: ("488d3d", 0x92A8C7, "'invalid wallet key'"),
    # <H256 as FromStr>::from_str 0x5bb89f0.
    0x5BB8A01: ("4883fa02", None, "two bytes or more ..."),
    0x5BB8A14: ("81f930780000", None, "... starting '0x' are dropped"),
    0x5BB8A69: ("488b2d", 0x64E0B90, "FromHexIter::next"),
    0x5BB8A7B: ("83f803", None, "None for a byte -> length error"),
    0x5BB8AA4: ("4983fd20", None, "32 bytes"),
    0x5BB8AB8: ("833c2403", None, "anything after them -> length error"),
    0x5BB8AD4: ("c7430801000000", None, "InvalidHexLength is tag 1"),
    # FromHexIter::next 0x5c4dab0.
    0x5C4DBDF: ("49be0026000001000000", None, "tab, LF, CR and space are skipped"),
    0x5C4DD2D: ("c6462801", None, "an odd digit count ends the iteration ..."),
    0x5C4DD31: ("c70701000000", None, "... with InvalidHexLength"),
    0x5C4DE21: ("41c70700000000", None, "a bad character is tag 0 ..."),
    0x5C4DE2C: ("49895f08", None, "... with its byte index at +8"),
    # FromHexError Debug 0x5c4d9b0.
    0x5C4D9C0: ("488d35", 0x944E04, "'Invalid input length'"),
    0x5C4DA15: ("488d15", 0x446157, "'Invalid character '{}' at position {}'"),
}

SLOTS = {
    0x64E0990: 0x1629690,  # chrono Utc::now
    0x64E11D0: 0x15609D0,  # LazyLock program label
    0x64E73D8: 0x564A410,  # wallet loader, hl_node.rs:493
    0x64E61C8: 0x4301AF0,
    0x64E0AE0: 0x150D0C0,
    0x64E0B78: 0x5BB78A0,  # <H160 as Debug>::fmt
    0x64E0AE8: 0x5C9B830,  # std::io::_print
    0x64E2190: 0x2F33ED0,  # k256 AffinePoint to_encoded_point
    0x64E0148: 0x5CDA910,  # tiny-keccak Keccak update
    0x64E0150: 0x5CDAD40,  # tiny-keccak Keccak finalize
    0x64EBCA8: 0x5BB89F0,  # <H256 as FromStr>::from_str
    0x64E1388: 0x16A22E0,  # address derivation
    0x64E0B90: 0x5C4DAB0,  # FromHexIter::next
    0x64AADB8: 0x5C4D9B0,  # FromHexError Debug in the vtable
}

TEXT = {
    0x605523: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x43460D: b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\x00",
    0x43B857: b"\xc0\x00",
    0x949BE7: b"stdout",
    0x47BD5C: b"invalid tag",
    0x47BE09: b"raw public key must be 64 bytes",
    0x92A897: b"no wallet key provided",
    0x92A8AD: b"could not parse wallet key",
    0x92A8C7: b"invalid wallet key",
    0x944E04: b"Invalid input length",
    0x446158: b"Invalid character '",
    0x459BD0: struct.pack("<Q", 64),
}

FDES = [0x16A22E0, 0x564A410, 0x5BB89F0, 0x5C4DAB0, 0x5C4D9B0, 0x4301AF0, 0x150D0C0, 0x2600610]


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
        f"dispatch entry, {len(CODE)} instruction anchors, {len(SLOTS)} slots, {len(TEXT)} data items "
        f"and {len(FDES)} FDE starts match; {len(offsets)} changed bytes and {len(SLOTS)} moved slots are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
