"""RE-004. Static comparison of spot fee request construction and map lookups."""
import json
import struct
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands


VA, CLASS, RING = 0x3C11DE0, 0x3D4E450, 0x4556D70
HASH, TOKEN, OUTCOME, WRITE = 0x47172C0, 0x3ED2180, 0x3ED2280, 0x45927A0
BOUNDS, OVERFLOW, FALLBACK = 0x64DF620, 0x64DF520, 0x64E4EC8
PRICE = 0x3C16680
SIZES = {VA: 549, CLASS: 264, RING: 289, HASH: 371, TOKEN: 244, OUTCOME: 244, WRITE: 471}
PROBE = [(0xae, 2, "anon.", 0x647A958), (0xb4, 9, "add_overflow", OVERFLOW),
         (0xca, 2, "anon.", 0x647A970), (0xd0, 9, "add_overflow", OVERFLOW),
         (0xd7, 2, "anon.", 0x647A850), (0xe3, 9, "panic_bounds_check", BOUNDS),
         (0xea, 2, "anon.", 0x647A940), (0xf0, 9, "add_overflow", OVERFLOW)]
SPEC = {
    VA: [(0x4e, 4, "5class17", CLASS), (0xbc, 4, "4hash17", HASH),
         (0xce, 4, "12get_index_of", TOKEN), (0x13f, 4, "4hash17", HASH),
         (0x154, 4, "12get_index_of", OUTCOME), (0x1ec, 4, "5price17", PRICE),
         (0x202, 2, ".data.rel.ro.", 0x6476678), (0x20b, 9, "panic_bounds_check", BOUNDS),
         (0x212, 2, "anon.", 0x6493B30), (0x221, 9, "panic_bounds_check", BOUNDS)],
    CLASS: [(0xb1, 4, "binary_search_by", RING), (0xd8, 9, "fallback", FALLBACK),
            (0xf8, 2, ".data.rel.ro.", 0x6479C38), (0x104, 9, "panic_bounds_check", BOUNDS)],
    RING: [], TOKEN: PROBE, OUTCOME: PROBE,
    HASH: [(0x7c, 4, "DefaultHasher", WRITE)], WRITE: [],
}
LOC = {
    0x6476678: ("l1/src/spot_meta.rs", 590, 25), 0x6479C38: ("l1/src/spot_meta.rs", 590, 25),
    0x6493B30: ("indexmap/src/map.rs", 762, 26), 0x647A850: ("indexmap/src/map/core.rs", 59, 35),
    0x647A958: ("hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
    0x647A970: ("hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
    0x647A940: ("hashbrown-0.15.2/src/raw/mod.rs", 88, 9),
}


def find(directory, name):
    found = []
    for obj in sorted(directory.glob("*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for sym in e.get_section_by_name(".symtab").get_symbol_by_name(name[6:]) or []:
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = e.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                assert e.get_section_by_name(".gcc_except_table." + sec.name[6:]) is None
                found.append((sec.name, *extract(e, sec.name), b""))
    item, = found
    return item


def objects(directory):
    items = {VA: find(directory, ".text.project")}
    aliases = []
    for a in (VA, CLASS, HASH):
        for r, (_, kind, _, dest) in zip(items[a][2], SPEC[a], strict=True):
            if kind != 4:
                continue
            sym = r["symbol"].removeprefix(".text.")
            obj = find(directory, ".text." + sym)
            if dest == PRICE:
                assert obj[1] == bytes.fromhex("ff2500000000")
                assert obj[2] == [dict(offset=2, width=4, kind=9, symbol="spot_quote", addend=-4)]
            elif dest in items:
                assert dest == HASH and obj == items[dest]
                aliases.append(sym)
            else:
                items[dest] = obj
    assert set(items) == set(SIZES) and len(aliases) == 1
    return items, aliases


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
    links = {}
    for addr, dest in [(BOUNDS, 0x1680CBF), (OVERFLOW, 0x1681DA0), (FALLBACK, 0x3C07600)]:
        assert ptr[addr] == dest and dest in fdes
        links[hex(addr)] = fdes[dest]
    for addr, (suffix, line, col) in LOC.items():
        n, l, k = struct.unpack("<QII", read(addr+8, 16))
        assert read(ptr[addr], n).endswith(suffix.encode()) and (l, k) == (line, col)
        links[hex(addr)] = [ptr[addr], n, suffix, l, k]
    assert fdes[PRICE]["end"] == 0x3c17390
    links["quote"] = fdes[PRICE]
    callers = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc in (0x23f1a0c, 0x23f1af2, 0x3c0d1e3, 0x3c0e5e4, 0x3c0e721):
        start = max(v for v in fdes if v <= pc)
        assert pc+5 <= fdes[start]["end"]
        code = list(md.disasm_lite(read(start, pc+5-start), start))
        assert code[-1] == (pc, 5, "call", hex(VA))
        lo = code[-4][0]
        callers.append(dict(start=start, call=pc, setup=lo, raw=read(lo, pc+5-lo).hex()))
        print(hex(start), hex(pc), "calls", hex(VA), callers[-1]["raw"])
    items, aliases = objects(directory/"first")
    assert (items, aliases) == objects(directory/"second")
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == SIZES[a]
        dest = read(a, size)
        placed = c.place(a, b, rel, fields, dest)
        for off, kind, _, dst, add in fields:
            if kind == 4:
                assert dst in fdes
        operands(a, dest, fields)
        stats = c.compare(b, dest, rel)
        assert stats["relocation_qualified"]
        equal = stats["raw_equal_bytes"]
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"] + 8 + c.word(linked, 8) == a and f["fde"] + 4 - c.word(linked, 4) == f["cie"]
        assert c.word(frame, 12) == c.word(linked, 12) == size
        assert f["lsda"] is None and not lsda and cie == common
        assert frame[12:] == linked[12:] + bytes(4 if a in (VA, RING) else 0)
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
        print(hex(a), equal, "/", size, "raw,", len(rel), "placed, CFI checked,",
              len(twins), "masked FDEs,", size, "mutations and", len(fields), "shifts rejected")
        docs[a] = dict(build="spot", symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), lsda=lsda.hex(), relocations=rel, placements=fields,
                       comparison=stats, masked_matches=twins)
        if a == VA:
            assert twins == [VA]
            docs[a]["source_offset"] = 0
            print("Unique among", sum(row["end"]-v == size for v, row in fdes.items()),
                  "equal-size text FDEs, no LSDA")
        else:
            docs[a]["source_hex"] = b.hex()
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], callers=callers,
                              links=links, hash_aliases=aliases,
                              support=[docs[a] for a in SIZES if a != VA])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
