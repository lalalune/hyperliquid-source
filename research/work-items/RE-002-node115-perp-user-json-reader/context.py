"""Static checks for the six UserState keys, epoch defaults, formatter and panic records."""
import struct


def context(t, record, check):
    def rel32(site, prefix):
        code = t.at(site, len(prefix) + 4)
        check(code.startswith(prefix), f"opcode at {site:#x}")
        return site + len(code) + struct.unpack_from("<i", code, len(prefix))[0]

    check(t.ends[0x3f51050] > 0x3f51309 and rel32(0x3f51305, b"\xe8") == 0x40bcb50, "caller")
    check(t.at(0x40bd7d7, 5) == bytes.fromhex("bf1a40f600"), "map epoch")
    check(t.at(0x40bddae, 5) == bytes.fromhex("be1a40f600"), "sequence epoch")
    table = rel32(0x40bcd26, b"\x48\x8d\x0d")
    check(table == 0x7c0ee4, "field table")
    arms = {"D": 0x40bd16c, "S": 0x40bcf1d, "l": 0x40bcec4, "p": 0x40bd10d,
            "r": 0x40bcdbe, "u": 0x40bce41}
    for i, delta in enumerate(struct.unpack("<50i", t.at(table, 200))):
        key = chr(ord("D") + i)
        check(table + delta == arms.get(key, 0x40bcd36), f"key {key!r}")
    print("Caller, 50 switch targets and both epoch defaults confirmed")

    def read_word(address):
        return struct.unpack("<Q", t.at(address, 8))[0]

    rels = {r["offset"]: (r, int(d["destination"], 16), op) for r, d, op in
            zip(record["relocations"], record["destinations"], record["operand_data"]) if r["kind"] == 2}
    check(len(rels) == 26, "all PC32 references")
    check(rels[0x1d9][1] == table, "recorded table")
    _, visitor, model = rels[0x1723]
    check(visitor == 0x6481360 and t.at(visitor, 24) == struct.pack("<QQQ", 0, 0, 1), "visitor table")
    check(t.at(visitor, 24) == bytes.fromhex(model["bytes"])[:24], "visitor layout")
    check([r["offset"] for r in model["relocations"]] == [24], "visitor method slot")
    check(t.dyn[visitor + 24] == ("", 0x3c4d170), "visitor method")
    title = rel32(0x3c4d17b, b"\x48\x8d\x35")
    check(t.at(0x3c4d182, 5) == bytes.fromhex("ba10000000") and t.at(title, 16) == b"struct UserState",
          "visitor expectation")
    for i, key in enumerate(b"lSDrpu"):
        start = 0x1785 + 0x74 * i
        _, literal, op = rels[start]
        check(t.at(literal, 1) == bytes([key]) == bytes.fromhex(op["bytes"]), "duplicate key")
        sym, formatter, _ = rels[start + 0x25]
        check("7Display3fmt" in sym["symbol"] and formatter == 0x46dd7f0, "formatter")
        _, template, op = rels[start + 0x34]
        check(template == 0x43351a and t.at(template, 22) == bytes.fromhex(op["bytes"]), "duplicate text")
    check(t.at(0x46dd7f0, 13) == bytes.fromhex("4889f0488b37488b57084889c7"), "str formatter argument moves")
    check(t.dyn[rel32(0x46dd7fd, b"\xff\x25")] == ("", 0x167fa70), "Formatter::pad")
    print("Visitor, six one-byte duplicate keys, Display references and format templates confirmed")
    for offset in (0x1b4d, 0x1b5a, 0x1b67, 0x1b74, 0x1b83, 0x1bd8):
        _, loc, model = rels[offset]
        file, actual, built, col = {
            0x647dd08: (b"read.rs", 570, 597, 9),
            0x647f5d0: (b"de.rs", 1838, 1838, 17),
            0x647f5e8: (b"de.rs", 1849, 1849, 17),
        }[loc]
        path = t.at(t.dyn[loc][1], read_word(loc + 8))
        check(path.endswith(b"serde_json/src/" + file), "source path")
        check(struct.unpack("<II", t.at(loc + 16, 8)) == (actual, col), "node location")
        check(struct.unpack_from("<II", bytes.fromhex(model["bytes"]), 16) == (built, col), "probe location")
        print(f"Location +{offset:#x} {file.decode()} target {actual}:{col} probe {built}:{col}")
