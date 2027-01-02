"""RE-004. Static comparison of BOLE scaled halves and their lookup and division helpers."""
import json
import struct
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands


VA, TREE, RING = 0x46DF170, 0x35BF460, 0x4556410
GOT, DIV = 0x64DFAF8, 0x63EFEC0
SPEC = {
    VA: [(0x6b, 4, "search_tree", TREE), (0x8f, 4, "binary_search_by", RING),
         (0xe7, 9, "__udivti3", GOT), (0x12b, 4, "search_tree", TREE),
         (0x14f, 4, "binary_search_by", RING), (0x1a9, 9, "__udivti3", GOT)],
    TREE: [], RING: [],
}


def find(directory, name):
    found = []
    for obj in sorted(directory.glob("*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            if e.get_section_by_name(name) is None:
                continue
            assert e.get_section_by_name(".gcc_except_table." + name[6:]) is None
            found.append((name, *extract(e, name), b""))
    assert len(found) == 1, f"exactly one {name}, found {len(found)}"
    item = found[0]
    return item


def objects(directory):
    main = find(directory / "30", ".text.halves")
    calls = main[2]
    assert len(calls) == 6
    assert [r["symbol"] for r in calls[:3]] == [r["symbol"] for r in calls[3:]]
    tree, ring = [find(directory / "30", ".text." + r["symbol"]) for r in calls[:2]]
    large = find(directory / "90", ".text.halves")
    return {VA: main, TREE: tree, RING: ring}, [(VA, "limit90", large)]


def division(test, f, read):
    with test.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("__udivti3")
        sec = elf.get_section(sym["st_shndx"])
        offset = sym["st_value"] - sec["sh_addr"]
        assert sec.name == ".text" and sym["st_info"]["type"] == "STT_FUNC"
        assert sym["st_size"] == f["end"] - DIV == 190 and offset >= 0
        body = sec.data()[offset:offset+190]
        assert body == read(DIV, 190)
        print("GOT", hex(GOT), "->", hex(DIV), "__udivti3 190/190 raw")
        return dict(slot=GOT, fde=f, symbol=sym.name, sha256=c.sha(body), source_hex=body.hex())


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
    slot, = [(kind, addr) for pos, kind, addr in
             struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if pos == GOT]
    assert slot == (8, DIV)
    divider = division(directory / "tests", fdes[DIV], read)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start, first, pc, stop = 0x38e5d00, 0x38e61cc, 0x38e6214, 0x38e6265
    assert start < first < pc < stop <= fdes[start]["end"]
    code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, stop-start), start)}
    assert code[pc] == ("call", hex(VA))
    assert code[first] == ("movups", "xmm0, xmmword ptr [rax]")
    assert code[0x38e61d7] == ("movups", "xmm0, xmmword ptr [rax + 0x10]")
    assert code[0x38e6202] == ("lea", "rdi, [rsp + 0x20]")
    assert code[0x38e6207] == ("lea", "rsi, [rsp + 0xe0]")
    assert code[0x38e620f] == ("lea", "rdx, [rsp + 8]")
    for at, off in [(0x38e6232, 0x20), (0x38e6242, 0x38)]:
        assert code[at] == ("test", f"byte ptr [rsp + {off:#x}], 1")
    for at, reg in [(0x38e6237, "r12"), (0x38e623e, "rbp"), (0x38e624a, "rdx"), (0x38e6259, "rcx")]:
        assert code[at] == ("cmove", reg + ", rax")
    callers = [dict(fde=fdes[start], call=pc, start=first, raw=read(first, stop-first).hex())]
    print(hex(pc), "halves call and tag checks", callers[0]["raw"])

    items, rejected = objects(directory/"first")
    assert (items, rejected) == objects(directory/"second")
    negatives = []
    for a, variant, item in rejected:
        expected = fdes[a]["end"] - a
        assert len(item[1]) != expected
        negatives.append(dict(start=a, build=variant, length=len(item[1]), expected=expected,
                              source_hex=item[1].hex(), relocations=item[2]))
        print("Rejected length", variant, hex(a), len(item[1]), "vs", expected)
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == {VA: 485, TREE: 146, RING: 308}[a]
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
        docs[a] = dict(build="limit30", symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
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
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]],
                              callers=callers, negatives=negatives,
                              support=[docs[TREE], docs[RING]], division=divider)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
