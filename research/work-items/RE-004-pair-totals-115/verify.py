"""RE-004. Static comparison of the paired token totals and the deque step."""
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands




VA, SEARCH = 0x46DE680, 0x45584B0
SPEC = {
    VA: [(0xac, 4, "binary_search_by", SEARCH), (0x18d, 4, "binary_search_by", SEARCH)],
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
    def build(path):
        names = []
        for obj in sorted(path.glob("*.o")):
            with obj.open("rb") as stream:
                names.extend(s.name for s in ELFFile(stream).iter_sections()
                             if s.name.startswith(".text._ZN4core5array") and "7try_map17" in s.name)
        section, = names
        pair = find(path, section)
        name, = {r["symbol"] for r in pair[2]}
        assert "binary_search_by" in name
        return pair, find(path, ".text." + name)

    pair, shorter = build(directory / "newgvn")
    stock, search = build(directory / "stock")
    assert search[0] == shorter[0]
    return {VA: pair, SEARCH: search}, [(VA, "stock", stock), (SEARCH, "newgvn", shorter)]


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

    callers = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, pc, first, stop in [(0x22e5090, 0x22e516e, 0x22e5140, 0x22e5178),
                                    (0x59443d0, 0x59444a8, 0x5944480, 0x59444ad)]:
        f = fdes[start]
        assert start <= first < pc < stop <= f["end"]
        code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, stop-start), start)}
        assert code[pc] == ("call", hex(VA))
        assert code[first+10] == ("cmovne", "rdx, rax")
        assert read(first+3, 3) == bytes.fromhex("488d15")
        assert first+10 + c.word(read(first+6, 4), 0) == 0x64fd958
        if start == 0x22e5090:
            assert code[0x22e5152] == ("shl", "rdi, 5")
            assert code[0x22e5156] == ("movupd", "xmm0, xmmword ptr [rax + rdi]")
            assert code[0x22e5169] == ("lea", "rsi, [rsp + 0x10]")
            assert code[pc+5] == ("mov", "word ptr [rbx], 0xd3")
        else:
            assert code[0x5944493] == ("shl", "r14, 5")
            assert code[0x5944497] == ("movups", "xmm0, xmmword ptr [rax + r14]")
            assert code[0x59444a5] == ("mov", "rsi, rsp")
        callers.append(dict(fde=f, call=pc, start=first, raw=read(first, stop-first).hex()))
        print(hex(pc), "pair call", callers[-1]["raw"])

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
        assert size == f["end"]-a == {VA: 496, SEARCH: 289}[a]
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
        docs[a] = dict(build="newgvn" if a == VA else "stock", symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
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
