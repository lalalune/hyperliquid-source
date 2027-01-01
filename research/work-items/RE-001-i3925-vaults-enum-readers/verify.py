"""RE-001 #3925. Place two Rust reader bodies at four node #115 ELF VAs."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = 0x1df1b70
# Independent placement inputs. Slots are addresses of GOT entries, not their values.
# The three instances share code generation but have separate constant pools and callees.
SPOT = {
    0x22a79f0: (0x641ccb0, 0x5ff7c4, 0x643e0e0, 0x17b4db0),
    0x4515ea0: (0x64622f0, 0x7d2ad2, 0x648a598, 0x2f34960),
    0x4d43240: (0x6497718, 0x916be3, 0x649ba88, 0x478e840),
}
JSON = [
    (110, 4, -4, "peek_error", 0x1d75420),
    (161, 9, -4, "parse_str", 0x64e08f8),
    (213, 2, -4, "normal", 0x5fe8ed), (224, 2, 0, "normal", 0x5fe8ed),
    (239, 2, -4, "parent", 0x5fe8f8), (250, 2, 0, "parent", 0x5fe8f8),
    (265, 2, -4, "child", 0x5fe8f3), (275, 2, 0, "child", 0x5fe8f3),
    (298, 2, -4, "variants", 0x643e020),
    (308, 4, -4, "unknown_variant", 0x2cf1360),
    (319, 4, -4, "fix_position", 0x2cf8390),
    (346, 2, -4, "visitor", 0x6423de0),
    (359, 4, -4, "peek_invalid_type", 0x1d76fd0),
    (368, 2, -4, "location", 0x64229e8),
    (374, 9, -4, "panic_const_add_overflow", 0x64df520),
]
GOT = {0x64e08f8: 0x5c56b60, 0x64df520: 0x1681da0}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def fields(va):
    if va == REL:
        return JSON
    return [(offset, kind, -4, name, target) for (offset, kind, name), target in zip(
        [(70, 2, "eof"), (161, 2, "VaultSpotMode"), (168, 2, "variants"),
         (187, 4, "deserialize_enum")], SPOT[va], strict=True)]


def extract(directory):
    """Read unlinked ThinLTO sections and validate every emitted ELF relocation."""
    from elftools.elf.elffile import ELFFile
    out = {}
    for path in sorted((directory / "release/deps").glob("vault_readers-*.vault_readers*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for i, sec in enumerate(elf.iter_sections()):
                if not sec.name.startswith(".text."):
                    continue
                if "VaultRelationship" in sec.name and "DeserializeSeed" in sec.name and sec.data_size == 378:
                    va = REL
                elif "VaultSpotMode" in sec.name and "Option" in sec.name and sec.data_size == 242:
                    va = min(SPOT)
                else:
                    continue
                actual = []
                for table in elf.iter_sections():
                    if table["sh_type"] != "SHT_RELA" or table["sh_info"] != i:
                        continue
                    symbols = elf.get_section(table["sh_link"])
                    for rel in table.iter_relocations():
                        actual.append((rel["r_offset"], rel["r_info_type"], rel["r_addend"],
                                       symbols.get_symbol(rel["r_info_sym"]).name))
                require(va not in out, "ambiguous object")
                for (off, kind, add, sym), spec in zip(sorted(actual), fields(va), strict=True):
                    require((off, kind, add) == spec[:3], (off, kind, add))
                    if kind in (4, 9):
                        require(spec[3] in sym, (sym, spec))
                out[va] = sec.data()
    require(set(out) == {REL, min(SPOT)}, "missing compiled reader sections")
    return out[REL] + out[min(SPOT)]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def place(original, va, entries):
    linked = bytearray(original)
    for off, kind, add, _, target in entries:
        require(kind in (2, 4, 9) and linked[off:off+4] == bytes(4), (hex(va), off))
        require(-(1 << 31) <= target + add - (va + off) < (1 << 31), "target out of PC32 range")
        struct.pack_into("<i", linked, off, target + add - (va + off))
    return bytes(linked)


def verify(image, bodies):
    rel = image.relative()

    def read(va, length):
        start = image.offset(va)
        return image.blob[start:start+length]

    def strings(va, values):
        for i, value in enumerate(values):
            slot = va + i * 16
            require(read(slot+8, 8) == struct.pack("<Q", len(value)), hex(slot))
            require(read(rel[slot], len(value)) == value, hex(slot))

    strings(0x643e020, [b"normal", b"child", b"parent"])
    for _, _, _, name, addr in JSON:
        if name in ("normal", "child", "parent"):
            require(read(addr, len(name)) == name.encode(), name)
    require(rel[0x6423de0+24] == 0x292c750, "visitor slot")
    image.exact_fde(0x292c750)
    require(read(0x7d08b6, 18) == b"variant identifier", "visitor text")
    require(0x292c762 + struct.unpack("<i", read(0x292c75e, 4))[0] == 0x7d08b6, "visitor reference")
    path, line, column = image.location(0x64229e8, rel)
    require(path.endswith("/serde_json/src/read.rs") and (line, column) == (570, 9), "Location")
    for eof, name, variants, _ in SPOT.values():
        strings(eof, [b"failed to fill whole buffer"])
        require(read(name, 13) == b"VaultSpotMode", hex(name))
        strings(variants, [b"D", b"U"])

    require(len(bodies) == 620, "unexpected source size")
    rows = []
    for va in (REL, *SPOT):
        original = bodies[:378] if va == REL else bodies[378:]
        entries = fields(va)
        _, end = image.exact_fde(va)
        require(end - va == len(original), "extent")
        expected = read(va, len(original))
        for _, kind, _, name, dest in entries:
            if kind == 9:
                require(rel[dest] == GOT[dest], name)
            if kind in (4, 9):
                image.exact_fde(GOT.get(dest, dest))
        linked = place(original, va, entries)
        require(linked == expected, f"{va:#x} body mismatch")
        # Both opcode damage and each misbound symbol must break equality.
        corrupt = bytes([original[0] ^ 1]) + original[1:]
        require(place(corrupt, va, entries) != expected, "accepted opcode mutation")
        for index, row in enumerate(entries):
            damaged = entries.copy()
            damaged[index] = (*row[:4], row[4] + 1)
            require(place(original, va, damaged) != expected, "accepted symbol mutation")
        rows.append(dict(start=hex(va), end=hex(end), bytes=len(original),
                         unplaced_equal=sum(x == y for x, y in zip(original, expected, strict=True)),
                         source_sha256=digest(original), linked_sha256=digest(linked),
                         target_sha256=digest(expected), placed_equal=len(linked),
                         fields=[dict(offset=o, kind=k, addend=a, name=n, binding=hex(t),
                                      resolved=hex(GOT.get(t, t))) for o, k, a, n, t in entries]))
    return {"target": SHA, "windows": rows, "negative_controls": sum(len(r["fields"])+1 for r in rows)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, help="compare saved Rust object sections")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    source = HERE / "unlinked.hex"
    records = HERE / "records.json"
    data = extract(args.build) if args.build else bytes.fromhex(source.read_text())
    result = verify(x86_115.load_image(expected=SHA), data)
    if args.write:
        require(args.build, "need compiled objects to write")
        source.write_text(data.hex() + "\n")
        records.write_text(json.dumps(result, indent=2) + "\n")
    require(data == bytes.fromhex(source.read_text()), "compiled bodies changed")
    require(result == json.loads(records.read_text()), "record mismatch")
    for row in result["windows"]:
        print(row["start"], row["unplaced_equal"], "->", row["placed_equal"], "/", row["bytes"])
    print("Rejected mutations:", result["negative_controls"])
