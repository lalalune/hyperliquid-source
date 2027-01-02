"""RE-004. Static comparison of the outcome token guard and its three direct callees."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands


VA, HASH, SEARCH, FULL = 0x469F810, 0x47172C0, 0x3ED2180, 0x3C0BDB0
FREE, RESUME = 0x64DF4A0, 0x63F0A50
SLOTS = {FREE: 0x635DE30, 0x64DF620: 0x1680CBF, 0x64DF830: 0x1680C10,
         0x64DF520: 0x1681DA0, 0x64DF9F0: 0x5C87D50}
LOCATIONS = {0x6476678: (590, 25), 0x64768D8: (119, 33)}
MESSAGES = {0x7DB3A1: b"outcome token already deployed", 0x7DB3D1: b"token is not outcome token",
            0x7DB3BF: b"token is not valid"}
SPEC = {
    VA: [(0xc6, 2, ".rodata.", 0x7DB3A1), (0xed, 2, ".rodata.", 0x7DB3D1),
         (0x117, 4, "4hash17h", HASH), (0x127, 4, "12get_index_of", SEARCH),
         (0x139, 4, "sys_full", FULL), (0x1bc, 2, ".rodata.", 0x7DB3BF),
         (0x1e9, 9, "sdallocx", FREE), (0x20a, 2, ".data.rel.ro.", 0x64768D8),
         (0x210, 9, "unwrap_failed", 0x64DF830), (0x219, 2, ".data.rel.ro.", 0x6476678),
         (0x21f, 9, "panic_bounds_check", 0x64DF620), (0x237, 9, "sdallocx", FREE),
         (0x23f, 4, "_Unwind_Resume", RESUME)],
    HASH: [(0x7c, 4, "DefaultHasher", 0x45927A0)],
    SEARCH: [(0xae, 2, "anon.", 0x647A958), (0xb4, 9, "add_overflow", 0x64DF520),
             (0xca, 2, "anon.", 0x647A970), (0xd0, 9, "add_overflow", 0x64DF520),
             (0xd7, 2, "anon.", 0x647A850), (0xe3, 9, "panic_bounds_check", 0x64DF620),
             (0xea, 2, "anon.", 0x647A940), (0xf0, 9, "add_overflow", 0x64DF520)],
    FULL: [(0x3a, 4, "3get17h", 0x4716CC0), (0x40, 2, "DEFAULT_STATE", 0x64FD958),
           (0x52, 2, "DEFAULT_STATE", 0x64FD958), (0xec, 4, "binary_search_by", 0x45584B0),
           (0x146, 2, "DEFAULT_STATE", 0x64FD958), (0x15c, 2, "DEFAULT_STATE", 0x64FD958),
           (0x163, 2, ".data.rel.ro.", 0x6476B20), (0x16a, 2, ".data.rel.ro.", 0x6476B48),
           (0x17d, 9, "Once4call", 0x64DF9F0)],
}


def objects(directory):
    result = {}
    files = sorted(directory.glob("*.o"))
    for obj in files:
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for section in e.iter_sections():
                name = section.name
                if not (name.startswith(".text.") and "8validate17h" in name):
                    continue
                assert VA not in result
                body, rel, frame, cie = extract(e, name)
                lsda = e.get_section_by_name(".gcc_except_table." + name[6:])
                result[VA] = name, body, rel, frame, cie, lsda.data()
                for row, (_, _, _, dest) in zip(rel, SPEC[VA], strict=True):
                    if dest in MESSAGES:
                        assert e.get_section_by_name(row["symbol"]).data() == MESSAGES[dest]
    # Use the actual relocation symbols. Other key widths have the same size.
    wanted = {}
    for row, (_, _, _, dest) in zip(result[VA][2], SPEC[VA], strict=True):
        if dest in SPEC:
            key = ".text." + row["symbol"]
            if key in wanted:
                raise ValueError(f"duplicate wanted symbol {key}")
            wanted[key] = dest
    for obj in files:
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for name, a in wanted.items():
                if e.get_section_by_name(name) is not None:
                    assert a not in result and e.get_section_by_name(".gcc_except_table." + name[6:]) is None
                    result[a] = name, *extract(e, name), b""
    assert result.keys() == SPEC.keys()
    return result


def measure(directory):
    path = c.ROOT / "artifacts/node/115/hl-node"
    image = path.read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 node #115", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sections = {s["name"]: s for s in c.sections(image)}

    def read(a, n):
        s, = [s for s in sections.values() if s["address"] and
              s["address"] <= a and a + n <= s["address"] + s["size"]]
        off = a - s["address"] + s["offset"]
        return image[off:off+n]

    rela = sections[".rela.dyn"]
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    assert all(ptr[k] == dst and dst in fdes for k, dst in SLOTS.items())
    for address, pos in LOCATIONS.items():
        assert read(ptr[address], 19) == b"l1/src/spot_meta.rs"
        assert read(address+8, 16) == struct.pack("<QII", 19, *pos)
    callers = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for addr, message in MESSAGES.items():
        assert read(addr, len(message)) == message
    start = 0x3C07DE0
    assert fdes[start]["end"] == 0x3C087A1
    code = {pc: (m, op) for pc, _, m, op in md.disasm_lite(read(start, 2497), start)}
    assert code[0x3C07FA9] == ("add", "r13, 0x20")
    for pc in (0x3C07FA4, 0x3C07FC0):
        assert code[pc-3] == ("mov", "rdx, r13")
        assert code[pc] == ("call", hex(VA))
        callers.append((pc, read(pc, 5).hex()))
        print(hex(pc), "direct to", hex(VA))
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    items = objects(directory/"first")
    assert items == objects(directory/"second")
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, 76 if a == FULL and row[0] in (0x40, 0x15c) else -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == {VA: 579, FULL: 393, HASH: 371, SEARCH: 244}[a]
        dest = read(a, size)
        placed = c.place(a, b, rel, fields, dest)
        for off, kind, _, dst, add in fields:
            if kind == 4 and dst != RESUME:
                assert dst in fdes
            if a == VA and off == 0x1e9:
                assert dest[off-2:off] == b"\xff\x25" and a+off+4+c.word(dest, off) == FREE
            else:
                operands(a, dest, [(off, kind, "", dst, add)])
        stats = c.compare(b, dest, rel)
        assert stats["relocation_qualified"]
        equal = stats["raw_equal_bytes"]
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"] + 8 + c.word(linked, 8) == a and f["fde"] + 4 - c.word(linked, 4) == f["cie"]
        assert c.word(frame, 12) == c.word(linked, 12) == size
        if a == VA:
            assert frame[16] == linked[16] == 4 and frame[21:] == linked[21:] + bytes(4)
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert lsda == read(f["lsda"], 16) == bytes.fromhex("ffff010c9b028802a50400a304200000")
        else:
            assert f["lsda"] is None and not lsda and cie == common and frame[12:] == linked[12:]
        twins = [v for v, row in fdes.items() if row["end"]-v == size and
                 c.compare(b, read(v, size), rel)["relocation_qualified"]]
        assert a in twins
        for i in range(size + len(fields)):
            damaged = bytearray(dest)
            expected = fields.copy()
            if i < size:
                damaged[i] ^= 1
            else:
                j = i-size
                off, k, role, dst, add = expected[j]
                expected[j] = (off, k, role, dst+1, add)
            try:
                c.place(a, b, rel, expected, damaged)
            except AssertionError:
                continue
            raise ValueError(f"accepted mutation {a:#x} {i}")
        print(hex(a), equal, "/", size, "raw,", len(rel), "placed, CFI matches,",
              len(twins), "masked FDEs,", size, "mutations and", len(fields), "shifts rejected")
        docs[a] = dict(symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), lsda=lsda.hex(), relocations=rel, placements=fields,
                       comparison=stats, masked_matches=twins)
        if a == VA:
            assert twins == [VA]
            docs[a]["source_offset"] = 0
            print("Unique among", sum(row["end"]-v == size for v, row in fdes.items()),
                  "equal-size text FDEs. LSDA", lsda.hex())
        else:
            docs[a]["source_hex"] = b.hex()
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], slots=SLOTS,
                              callers=callers, locations=LOCATIONS, support=[docs[HASH], docs[SEARCH], docs[FULL]])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
