"""RE-004. Static comparison of the paired available balances and the deque step."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands




VA, SEARCH, GET = 0x46DE870, 0x45584B0, 0x4716CC0
DEFAULT, ALERT, ONCE = 0x64FD958, 0x64E4EA8, 0x64DF9F0
SLOTS = {ALERT: 0x4524E40, ONCE: 0x5C87D50, DEFAULT: 0x3D25C00,
         0x6476B38: 0x3CED300, 0x6476B40: 0x3C4C590}
LOCATIONS = {0x6487478: (b"l1/src/qtys/impl_wei.rs", 6, 1),
             0x6476B48: (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20)}
SPEC = {
    VA: [(0x3e, 4, "3get17h", GET), (0x47, 2, "DEFAULT_STATE", DEFAULT),
         (0x59, 2, "DEFAULT_STATE", DEFAULT), (0xea, 4, "binary_search_by", SEARCH),
         (0x148, 2, ".data.rel.ro.", 0x6487478), (0x153, 9, "alert", ALERT),
         (0x17c, 4, "3get17h", GET), (0x182, 2, "DEFAULT_STATE", DEFAULT),
         (0x21a, 4, "binary_search_by", SEARCH), (0x277, 2, ".data.rel.ro.", 0x6487478),
         (0x281, 9, "alert", ALERT), (0x2a3, 2, "DEFAULT_STATE", DEFAULT),
         (0x2b9, 2, "DEFAULT_STATE", DEFAULT), (0x2c0, 2, ".data.rel.ro.", 0x6476B20),
         (0x2c7, 2, ".data.rel.ro.", 0x6476B48), (0x2d7, 9, "Once4call", ONCE),
         (0x2f2, 2, "DEFAULT_STATE", DEFAULT), (0x2f9, 2, ".data.rel.ro.", 0x6476B20),
         (0x300, 2, ".data.rel.ro.", 0x6476B48), (0x313, 9, "Once4call", ONCE)],
    SEARCH: [],
}


def find(directory, name):
    assert name.startswith(".text."), name
    found = []
    for obj in sorted(directory.glob("*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            if e.get_section_by_name(name) is None:
                continue
            assert e.get_section_by_name(".gcc_except_table." + name[6:]) is None
            found.append((name, *extract(e, name), b""))
    item, = found
    return item


def objects(directory):
    result = {VA: find(directory, ".text.available")}
    rel = {r["offset"]: r["symbol"] for r in result[VA][2]}
    for group in [(0x3e, 0x17c), (0xea, 0x21a), (0x148, 0x277), (0x2c0, 0x2f9),
                  (0x2c7, 0x300), (0x47, 0x59, 0x182, 0x2a3, 0x2b9, 0x2f2)]:
        assert len({rel[i] for i in group}) == 1
    result[SEARCH] = find(directory, ".text." + rel[0xea])
    return result, find(directory, ".text." + rel[0x3e])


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

    assert read(DEFAULT + 80, 4) == struct.pack("<I", 3)
    assert read(0x6476B20, 24) == struct.pack("<QQQ", 0, 8, 8)
    locations = {}
    for address, (file, line, col) in LOCATIONS.items():
        assert read(ptr[address], len(file)) == file
        assert read(address+8, 16) == struct.pack("<QII", len(file), line, col)
        locations[address] = (file.decode(), line, col)
    start, pc = 0x420D4A0, 0x420D5B6
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, fdes[start]["end"] - start), start)}
    assert code[0x420D543] == ("call", "0x46dfab0")
    assert code[0x420D58B] == ("cmp", "r13, qword ptr [rsp + 0x20]")
    assert code[0x420D590] == ("jne", "0x420d56b")
    assert code[0x420D592] == ("mov", "rax, qword ptr [r12 + 0x18]")
    assert code[0x420D597] == ("mov", "rcx, qword ptr [r12 + 0x38]")
    assert code[pc] == ("call", hex(VA))
    assert code[pc+5] == ("mov", "rax, qword ptr [rsp + 0x28]")
    assert code[pc+10] == ("mov", "rcx, qword ptr [rsp + 0x30]")
    assert code[pc+15] == ("cmp", "rcx, rax") and code[pc+18] == ("cmovb", "rax, rcx")
    callers = [(pc, read(pc, 22).hex(), read(0x420D543, pc-0x420D543).hex())]
    print(hex(pc), "pair followed by unsigned minimum", callers[0][1])
    items, rejected = objects(directory/"first")
    assert (items, rejected) == objects(directory/"second")
    assert fdes[GET]["end"]-GET == 205 and len(rejected[1]) != 205
    negatives = [dict(start=GET, length=len(rejected[1]), expected=205,
                      source_hex=rejected[1].hex(), relocations=rejected[2])]
    print("Rejected length", hex(GET), len(rejected[1]), "vs 205")
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, 76 if a == VA and row[0] in (0x47, 0x182, 0x2b9, 0x2f2) else -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == {VA: 799, SEARCH: 289}[a]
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
        assert frame[12:] == linked[12:]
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
                              callers=callers, locations=locations, negatives=negatives,
                              support=[docs[SEARCH]])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
