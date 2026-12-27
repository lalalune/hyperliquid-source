"""Static anchors outside the 2048-byte array reader body and seven PC32 data references."""
import struct


def context(t, rec, check):
    def rel32(site, prefix):
        code = t.at(site, len(prefix) + 4)
        check(code.startswith(prefix), f"opcode at {site:#x}")
        return site + len(code) + struct.unpack_from("<i", code, len(prefix))[0]

    # Both incoming callers of 0x3fd2880 (LtHash struct decoder and RawHash decoder)
    # plus the internal direct callees inside 0x3fd2880.
    for caller, call, dest in (
        (0x40833F0, 0x4083A13, 0x3FD2880),
        (0x36C5FA0, 0x36C5FC7, 0x3FD2880),
        (0x3FD2880, 0x3FD28F3, 0x3EF1A90),
        (0x3FD2880, 0x3FD2998, 0x3EF1A90),
        (0x3FD2880, 0x3FD2A16, 0x3F4CB30),
        (0x3FD2880, 0x3FD2A35, 0x3F86140),
        (0x3FD2880, 0x3FD2AB4, 0x3EF3560),
        (0x3FD2880, 0x3FD2BA7, 0x45A8F80),
        (0x3FD2880, 0x3FD2BC9, 0x3F38B20),
        (0x3FD2880, 0x3FD2BE7, 0x4671240),
        (0x3FD2880, 0x3FD2BF2, 0x4671240),
        (0x3FD2880, 0x3FD2C11, 0x3EF2AB0),
        (0x3FD2880, 0x3FD2C27, 0x3EF2AB0),
        (0x3FD2880, 0x3FD2C3A, 0x45A8F80),
        (0x3FD2880, 0x3FD2C9D, 0x3F1B6D0),
        (0x3FD2880, 0x3FD2CAE, 0x3F1B6D0),
    ):
        check(caller <= call < t.ends[caller] - 4 and dest in t.ends, "caller and callee FDEs")
        check(rel32(call, b"\xe8") == dest, f"call at {call:#x}")

    # Width-2048 and 2033-byte tail copy immediates inside 0x3fd2880.
    check(t.at(0x3FD29EA, 5) == bytes.fromhex("ba00080000"), "2048-byte memset length")
    check(t.at(0x3FD2A4E, 7) == bytes.fromhex("4981ff00080000"), "2048-element loop bound")
    check(t.at(0x3FD2AF2, 7) == bytes.fromhex("4881ff00080000"), "2048-byte slice length check")
    for site in (0x3FD2A79, 0x3FD2B1C, 0x3FD2B45):
        check(t.at(site, 5) == bytes.fromhex("baf1070000"), f"2033-byte tail copy at {site:#x}")

    # GOT imports and internal GOT target for SliceRead::parse_str_raw.
    check(t.dyn[rel32(0x3FD292B, b"\xff\x15")] == ("", 0x5C56F10), "SliceRead::parse_str_raw GOT")
    check(t.dyn[rel32(0x3FD29F1, b"\xff\x15")][0] == "memset", "memset import")
    check(t.dyn[rel32(0x3FD2A7E, b"\xff\x15")][0] == "memcpy", "memcpy import")

    # Seven PC32 data references: 4x ByteArrayVisitor<2048> Expected vtable + 3x panic Location.
    fields = [
        (r["offset"], int(d["destination"], 16), op)
        for r, d, op in zip(rec["relocations"], rec["destinations"], rec["operand_data"])
        if r["kind"] == 2
    ]
    check([p for p, _, _ in fields] == [795, 901, 923, 945, 978, 991, 1004], "PC32 data offsets")

    for off, table, data in fields[:4]:
        check(table == 0x647AF80 and t.at(table, 24) == struct.pack("<QQQ", 0, 0, 1), f"visitor vtable at +{off:#x}")
        check(bytes.fromhex(data["bytes"])[:24] == t.at(table, 24), f"compiled vtable layout at +{off:#x}")
        check([r["offset"] for r in data["relocations"]] == [24], f"compiled visitor method at +{off:#x}")

    check(t.dyn[0x647AF80 + 24] == ("", 0x3F146F0), "expected formatter")
    check(t.ends[0x3F146F0] - 0x3F146F0 == 58, "formatter FDE size")
    num_va = rel32(0x3F146FB, b"\x48\x8d\x05")
    lit_va = rel32(0x3F14713, b"\x48\x8d\x15")
    check(num_va == 0x4599D0 and struct.unpack("<Q", t.at(num_va, 8))[0] == 2048, "visitor width 2048")
    check(lit_va == 0x43D11D and t.at(lit_va, 26) == b"\x17a byte array of length \xc0\x00", "visitor expectation")

    for (off, loc, data), (file, actual, built, column) in zip(
        fields[4:],
        [
            (b"read.rs", 570, 570, 9),
            (b"de.rs", 1750, 1750, 17),
            (b"de.rs", 1750, 1750, 17),
        ],
    ):
        _, length, line, col = struct.unpack("<QQII", t.at(loc, 24))
        path = t.at(t.dyn[loc][1], length)
        check(
            path.endswith(b"serde_json/src/" + file) and (line, col) == (actual, column),
            f"node location at {loc:#x}",
        )
        check(
            struct.unpack_from("<II", bytes.fromhex(data["bytes"]), 16) == (built, column),
            f"probe location at +{off:#x}",
        )
        print(f"Location +{off:#x} {file.decode()} target {line}:{col} probe {built}:{column}")

    print("LtHash/RawHash callers, ByteArrayVisitor<2048> vtable, and 3 panic locations passed")
