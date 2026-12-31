"""RE-004. Static comparison of the spot registration and lookup/growth callees."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, operands



VA, SEARCH, SPOTS, LINKS = 0x3C484F0, 0x4556D70, 0x43BBE20, 0x43BBCD0
ENTRY = 0x64E7CF0
SLOTS = {ENTRY: VA, 0x64E60C0: SPOTS, 0x64E6100: LINKS, 0x64DF830: 0x1680C10, 0x64DF498: 0x141E264}
LOCATIONS = {0x64768F0: (125, 37)}
MESSAGES = {0x7BC06B: b"too many spots", 0x7BC047: b"cannot use same base and quote token",
            0x7BBFE3: b"cannot use USDC as base token", 0x7BC000: b"token is not quote token",
            0x7BC033: b"duplicate spot asset", 0x7BC018: b"unexpected first spot asset"}
GROW = [(0x36, 4, "finish_grow", 0x43BD550), (0x60, 9, "handle_error", 0x64DF498)]
SPEC = {
    VA: [(0x20, 2, ".rodata.", 0x7BC06B), (0x49, 2, ".rodata.", 0x7BC047),
         (0xfd, 2, ".rodata.", 0x7BBFE3), (0x133, 4, "binary_search_by", SEARCH),
         (0x189, 2, ".rodata.", 0x7BC000), (0x23b, 9, "grow_one", 0x64E60C0),
         (0x282, 9, "grow_one", 0x64E6100), (0x2ae, 2, ".rodata.", 0x7BC033),
         (0x2e8, 2, ".rodata.", 0x7BC018), (0x300, 2, ".data.rel.ro.", 0x64768F0),
         (0x306, 9, "unwrap_failed", 0x64DF830)],
    SPOTS: GROW, LINKS: GROW, SEARCH: [],
}


# From RE-004-aggregate-update-115/check.py, accepting .text.unlikely grow sections.
def extract(e, section):
    tab = e.get_section_by_name(".symtab")
    name = section.removeprefix(".text.").removeprefix("unlikely.")
    s, = tab.get_symbol_by_name(name)
    idx = s["st_shndx"]
    sec = e.get_section(idx)
    assert sec.name == section and s["st_info"]["type"] == "STT_FUNC"
    assert s["st_value"] == 0 and s["st_size"] == sec.data_size
    rel = e.get_section_by_name(".rela" + section)
    rows = []
    if rel:
        assert rel["sh_info"] == idx
        for r in rel.iter_relocations():
            sym = tab.get_symbol(r["r_info_sym"])
            label = sym.name or e.get_section(sym["st_shndx"]).name
            rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                             symbol=label, addend=r["r_addend"]))
    pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
           if tab.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
    pos = pc["r_offset"] - 8
    eh = e.get_section_by_name(".eh_frame").data()
    return sec.data(), rows, c.frame(eh, pos), c.frame(eh, pos+4-c.word(eh, pos+4))



def find(directory, name):
    found = []
    for obj in sorted(directory.glob("*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            if e.get_section_by_name(name) is None:
                continue
            assert e.get_section_by_name(".gcc_except_table." + name[6:]) is None
            found.append((name, *extract(e, name), b""))
            if name == ".text.register":
                for row, (_, _, _, dst) in zip(found[-1][2], SPEC[VA], strict=True):
                    if dst in MESSAGES:
                        assert e.get_section_by_name(row["symbol"]).data() == MESSAGES[dst]
    item, = found
    return item


def objects(directory):
    result = {VA: find(directory, ".text.register")}
    rel = {r["offset"]: r["symbol"] for r in result[VA][2]}
    for offset, key in [(0x23b, SPOTS), (0x282, LINKS)]:
        result[key] = find(directory, ".text.unlikely." + rel[offset])
    # Stock codegen and new GVN trade off the two extents. Keep both negatives.
    search = ".text." + rel[0x133]
    result[SEARCH] = find(directory / "stock", search)
    negatives = [find(directory, search), find(directory / "stock", ".text.register")]
    return result, negatives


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

    for start, pc in [(0x2C53850, 0x2C53B11), (0x55C4CC0, 0x55C4F48), (0x55C5530, 0x55C57B8)]:
        size = fdes[start]["end"] - start
        code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, size), start)}
        assert code[pc][0] == "call" and code[pc+6][0] == "movzx"
        insn = read(pc, 6)
        assert insn[:2] == bytes.fromhex("ff15") and pc + 6 + c.word(insn, 2) == ENTRY
        callers.append((start, pc, insn.hex(), code[pc+6]))
        print(hex(start), hex(pc), insn.hex(), "via", hex(ENTRY))
    items, rejected = objects(directory/"first")
    assert (items, rejected) == objects(directory/"second")
    negatives = []
    for obj, a in zip(rejected, (SEARCH, VA), strict=True):
        body = obj[1]
        expected = fdes[a]["end"] - a
        assert len(body) != expected
        print("Rejected length", hex(a), len(body), "vs", expected)
        negatives.append(dict(start=a, length=len(body), expected=expected,
                              source_hex=body.hex(), relocations=obj[2]))
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == {VA: 778, SPOTS: 100, LINKS: 100, SEARCH: 289}[a]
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
        assert frame[12:] == linked[12:] + (bytes(4) if a in (VA, SEARCH) else b"")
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
                  "equal-size text FDEs, no LSDA")
        else:
            docs[a]["source_hex"] = b.hex()
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], slots=SLOTS,
                              callers=callers, locations=LOCATIONS, negatives=negatives,
                              support=[docs[SPOTS], docs[LINKS], docs[SEARCH]])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
