"""Static anchors outside the address-set body and four PC32 data references."""
import struct


def context(t, rec, check):
    def rel32(site, prefix):
        code = t.at(site, len(prefix) + 4)
        check(code.startswith(prefix), f"opcode at {site:#x}")
        return site + len(code) + struct.unpack_from("<i", code, len(prefix))[0]

    for caller, call, dest in ((0x40908e0, 0x4092954, 0x3eee070),
                               (0x3eee070, 0x3eee0b5, 0x3fbf8d0),
                               (0x3fbf8d0, 0x3fbfa3f, 0x3d41ee0),
                               (0x3fbf8d0, 0x3fbf9fc, 0x370c720),
                               (0x3ef0aa0, 0x3ef0ae5, 0x3fc1c70)):
        check(caller <= call < t.ends[caller] - 4 and dest in t.ends, "caller and callee FDEs")
        check(rel32(call, b"\xe8") == dest, f"call at {call:#x}")
    check(t.ends[0x3fc1c70] - 0x3fc1c70 == 1706, "distinct pair-set reader")
    check(t.at(0x3fbfad0, 5) == bytes.fromhex("ba14000000"), "20-byte compare")
    check(t.dyn[rel32(0x3fbfada, b"\xff\x15")][0] == "memcmp", "memcmp import")
    check(t.at(0x3fbfaf0, 4) == bytes.fromhex("4983c514"), "20-byte stride")
    check(rel32(0x3fbfafd, b"\x0f\x84") == 0x3fbfa01, "equal key skips insertion")
    print("Exchange sequence -> element -> set -> FixedBytes<20> check passed")
    fields = [(r["offset"], int(d["destination"], 16), op) for r, d, op in
              zip(rec["relocations"], rec["destinations"], rec["operand_data"]) if r["kind"] == 2]
    check([p for p, _, _ in fields] == [948, 1002, 1015, 1028], "PC32 data offsets")
    _, table, data = fields[0]
    check(table == 0x647e078 and t.at(table, 24) == struct.pack("<QQQ", 0, 0, 1), "visitor vtable")
    check(bytes.fromhex(data["bytes"])[:24] == t.at(table, 24), "compiled vtable layout")
    check([r["offset"] for r in data["relocations"]] == [24], "compiled visitor method")
    check(t.dyn[table + 24] == ("", 0x38db620), "expected formatter")
    lit = rel32(0x38db62b, b"\x48\x8d\x35")
    check(t.at(0x38db632, 5) == bytes.fromhex("ba0a000000") and t.at(lit, 10) == b"a sequence",
          "visitor expectation")
    for (off, loc, data), (file, actual, built, column) in zip(fields[1:], [
            (b"read.rs", 570, 597, 9), (b"de.rs", 1750, 1750, 17), (b"de.rs", 1750, 1750, 17)]):
        _, length, line, col = struct.unpack("<QQII", t.at(loc, 24))
        path = t.at(t.dyn[loc][1], length)
        check(path.endswith(b"serde_json/src/" + file) and (line, col) == (actual, column),
              f"node location at {loc:#x}")
        check(struct.unpack_from("<II", bytes.fromhex(data["bytes"]), 16) == (built, column),
              f"probe location at +{off:#x}")
        print(f"Location +{off:#x} {file.decode()} target {line}:{col} probe {built}:{column}")
