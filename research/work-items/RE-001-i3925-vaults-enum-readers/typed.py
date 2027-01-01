"""RE-001 #3925. Rebuild seven vault bodies previously attributed to Side or CStakingPtc."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from verify import HERE, ROOT, SHA, SPOT, digest, place, require, x86_115

# Order is the order of RELA fields in the source sections. All addends are -4.
PARENT = (
    (87, 2, "mptc"), (103, 4, "UsdcNtl"), (133, 2, "ptc"), (149, 4, "UsdcNtl"),
    (284, 9, "memcpy"), (349, 4, "do_reserve_and_handle"), (408, 9, "syntax"),
    (459, 4, "do_reserve_and_handle"), (495, 4, "do_reserve_and_handle"),
    (534, 4, "do_reserve_and_handle"), (550, 2, "ser_add"), (556, 9, "panic_const_add_overflow"),
    (563, 2, "ser_sub"), (569, 9, "panic_const_sub_overflow"),
)
VISIT = ((24, 4, "any_inner"), (262, 2, "eof"))
MODE = (
    (105, 4, "peek_error"), (128, 4, "UnitVariantAccess"), (229, 4, "13VariantAccess"),
    (258, 4, "unit_variant"), (298, 4, "unit_variant"), (458, 4, "5error"),
    (573, 2, "read_add"), (579, 9, "panic_const_add_overflow"),
    (586, 2, "de_depth"), (592, 9, "panic_const_sub_overflow"),
    (599, 2, "de_depth"), (605, 9, "panic_const_add_overflow"),
    (623, 4, "drop_in_place"), (631, 4, "_Unwind_Resume"), (637, 9, "panic_in_cleanup"),
)
PEEK = (
    (39, 4, "position_of_index"), (58, 9, "syntax"), (65, 2, "peek_add"),
    (71, 9, "panic_const_add_overflow"), (84, 4, "ErrorCode"),
    (92, 4, "_Unwind_Resume"), (98, 9, "panic_in_cleanup"),
)
ERROR = (
    (23, 4, "position_of_index"), (42, 9, "syntax"), (53, 4, "ErrorCode"),
    (61, 4, "_Unwind_Resume"), (67, 9, "panic_in_cleanup"),
)
SPECS = {102: (PEEK, "StrReadE10peek_error"), 71: (ERROR, "StrReadE5error"),
         573: (PARENT, "ParentVaultState", "PrettyFormatter"),
         341: (VISIT, "VaultSpotMode", "visit_enum", "13VariantAccess", "ReadRefReader"),
         641: (MODE, "VaultSpotMode", "StrRead", "Deserialize11deserialize")}


def parent(entry, ptc, reserve, add, sub):
    return (0x45a030, entry, ptc, entry, 0x64df508, reserve, 0x64e0b08, reserve,
            reserve, reserve, add, 0x64df520, sub, 0x64df848)


def mode(peek, unit, variant, read_unit, error, read, depth, drop):
    return (peek, unit, variant, read_unit, read_unit, error, read, 0x64df520, depth,
            0x64df848, depth, 0x64df520, drop, 0x63f0a50, 0x64df4c0)


def helpers(drop):
    return ((102, (0x5c56920, 0x64e0b08, 0x64c24e0, 0x64df520, drop, 0x63f0a50, 0x64df4c0)),
            (71, (0x5c56920, 0x64e0b08, drop, 0x63f0a50, 0x64df4c0)))


BINDINGS = {
    0x1d75420: helpers(0x1daeb80)[0], 0x1d77b20: helpers(0x1daeb80)[1],
    0x3ef1a90: helpers(0x3f3c090)[0], 0x3ef3450: helpers(0x3f3c090)[1],
    0x276ef80: (573, parent(0x258e660, 0x5f7198, 0x231e050, 0x643b6d0, 0x643b6a0)),
    0x36cb530: (573, parent(0x4649110, 0x79db76, 0x43bd910, 0x646a190, 0x646a160)),
    0x2861470: (341, (0x1a61b60, 0x644b120)),
    0x44403d0: (341, (0x31ea7e0, 0x648f540)),
    0x4d61060: (341, (0x49d4410, 0x64b0270)),
    0x28bb610: (641, mode(0x1d75420, 0x1e23c40, 0x1defea0, 0x1e3e7c0,
                          0x1d77b20, 0x6440bc0, 0x6440cb0, 0x2932240)),
    0x44a7ec0: (641, mode(0x3ef1a90, 0x3fb8b50, 0x3f7d250, 0x3fd2750,
                          0x3ef3450, 0x648c940, 0x648de00, 0x44e1540)),
}
GOT = {0x64e0b08: 0x5c54800, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40, 0x64df4c0: 0x1680cab}
LOC = {"peek_add": ("read", 580, 59), "ser_add": ("ser", 2022, 9), "ser_sub": ("ser", 2032, 9),
       "read_add": ("read", 570, 9), "de_depth": ("de", 1882, 17)}


def extract(directory):
    from elftools.elf.elffile import ELFFile
    out = {}
    locations = {}
    references = {}
    deps = directory / "release/deps"
    for path in [*deps.glob("vault_readers-*.vault_readers*.rcgu.o"),
                 *deps.glob("vault_readers-*.serde_json-*.rcgu.o.rcgu.o")]:
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                index = sym["st_shndx"]
                if not isinstance(index, int) or not index or sym["st_value"]:
                    continue
                sec = elf.get_section(index)
                if sec.name.startswith(".data.rel.ro") and sec.data_size == 24:
                    locations[sym.name or sec.name] = struct.unpack_from("<II", sec.data(), 16)
            if ".serde_json-" in path.name:
                continue
            for i, sec in enumerate(elf.iter_sections()):
                n = sec.data_size
                if n not in SPECS or not sec.name.startswith(".text."):
                    continue
                spec, *names = SPECS[n]
                if not all(name in sec.name for name in names):
                    continue
                fields = []
                for table in elf.iter_sections():
                    if table["sh_type"] != "SHT_RELA" or table["sh_info"] != i:
                        continue
                    symbols = elf.get_section(table["sh_link"])
                    for r in table.iter_relocations():
                        sym = symbols.get_symbol(r["r_info_sym"])
                        name = sym.name or elf.get_section(sym["st_shndx"]).name
                        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                for (off, kind, add, name), (pos, typ, label) in zip(sorted(fields), spec, strict=True):
                    require((off, kind, add) == (pos, typ, -4), (off, kind, add))
                    if label in LOC:
                        references[name] = LOC[label][1:]
                    if kind != 2:
                        require(label in name, (label, name))
                    if label in ("any_inner", "UnitVariantAccess", "13VariantAccess"):
                        require("VaultSpotMode" in name, name)
                require(n not in out, "duplicate build section")
                out[n] = sec.data()
    for name, expected in references.items():
        require(locations.get(name) == expected, (name, locations.get(name), expected))
    return b"".join(out[n] for n in SPECS)


def check(image, data):
    rel = image.relative()
    def read(va, n):
        i = image.offset(va)
        return image.blob[i:i+n]

    dyn = subprocess.check_output(["readelf", "-rW", ROOT / "artifacts/node/115/hl-node"], text=True)
    for addr, sym in ((0x64df508, "memcpy"), (0x64ee178, "_Unwind_Resume")):
        require(any(line.startswith(f"{addr:016x} ") and f" {sym}@" in line
                    for line in dyn.splitlines()), sym)
    require(read(0x63f0a50, 6) == b"\xff\x25" + struct.pack("<i", 0x64ee178 - 0x63f0a56), "PLT")
    compiled = {}
    for n in SPECS:
        compiled[n], data = data[:n], data[n:]
    require(not data, "trailing object bytes")
    rows = []
    for va, (n, targets) in BINDINGS.items():
        obj = compiled[n]
        _, end = image.exact_fde(va)
        require(len(obj) == end - va == n, hex(va))
        entries = []
        for (off, kind, label), dest in zip(SPECS[n][0], targets, strict=True):
            entries.append((off, kind, -4, label, dest))
            if label in ("mptc", "ptc"):
                require(read(dest, len(label)) == label.encode(), label)
            elif label == "eof":
                require(read(rel[dest], 27) == b"failed to fill whole buffer" and
                        read(dest+8, 8) == struct.pack("<Q", 27), label)
            elif label in LOC:
                src, line, col = image.location(dest, rel)
                file, l, c = LOC[label]
                require(src.endswith(f"/serde_json/src/{file}.rs") and (line, col) == (l, c), label)
            elif kind == 9 and label != "memcpy":
                require(rel[dest] == GOT[dest], label)
                image.exact_fde(rel[dest])
            elif kind == 4 and label != "_Unwind_Resume":
                image.exact_fde(dest)
        if n == 641:
            variants = SPOT[0x22a79f0 if va == 0x28bb610 else 0x4515ea0][2]
            for caller, off in zip(targets[1:3], (0xd3, 0x124), strict=True):
                ref = caller + off
                require(read(ref, 7) == b"\x48\x8d\x15" + struct.pack("<i", variants-ref-7), hex(ref))
            for ix, name in enumerate((b"D", b"U")):
                slot = variants + 16*ix
                require(read(rel[slot], 1) == name and read(slot+8, 8) == struct.pack("<Q", 1), name)
        target = read(va, n)
        linked = place(obj, va, entries)
        require(linked == target, hex(va))
        require(place(bytes([obj[0] ^ 1]) + obj[1:], va, entries) != target, "opcode")
        for i, entry in enumerate(entries):
            changed = entries.copy()
            changed[i] = (*entry[:4], entry[4] + 1)
            require(place(obj, va, changed) != target, "binding")
        rows.append(dict(start=hex(va), end=hex(end), record=SPECS[n][1],
                         previous={573: "CStakingPtc", 341: "Side", 641: "Side"}.get(n),
                         unplaced_equal=sum(x == y for x, y in zip(obj, target, strict=True)),
                         source_sha256=digest(obj), placed_sha256=digest(linked),
                         target_sha256=digest(target), placed_equal=n,
                         fields=[(o, k, a, name, hex(t)) for o, k, a, name, t in entries]))
    return dict(target=SHA, windows=rows, mutations=sum(1+len(r["fields"]) for r in rows))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", type=Path)
    cli.add_argument("--write", action="store_true")
    args = cli.parse_args()
    source = HERE / "typed.hex"
    records = HERE / "typed.json"
    bodies = extract(args.build) if args.build else bytes.fromhex(source.read_text())
    result = check(x86_115.load_image(expected=SHA), bodies)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        require(args.build, "supply a build")
        source.write_text(bodies.hex() + "\n")
        records.write_text(text)
    require(bodies == bytes.fromhex(source.read_text()) and text == records.read_text(), "replay")
    for row in result["windows"]:
        print(row["start"], row["record"], row["unplaced_equal"], "->", row["placed_equal"])
    print("Rejected mutations", result["mutations"])
