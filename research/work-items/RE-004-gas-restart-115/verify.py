"""RE-004. Static comparison of asset gas auction restart."""
import json
import struct
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands


VA, RUN, LOC, PANIC = 0x42306F0, 0x422CFF0, 0x64768D8, 0x64DF830
SPEC = {VA: [
    (0x48, 2, ".LCPI", 0x451210), (0x50, 2, ".LCPI", 0x450170),
    (0x68, 2, "3POW17", 0x7CAB68), (0x154, 2, ".rodata.", 0x7BAC52),
    (0x169, 2, ".LCPI", 0x453530), (0x1a2, 4, "8dispatch17", RUN),
    (0x221, 2, ".data.rel.ro.", LOC), (0x227, 9, "unwrap_failed", PANIC),
]}


def objects(directory, read):
    items = {}
    for path in directory.glob("*.rcgu.o"):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            name = ".text.restart"
            if e.get_section_by_name(name) is None:
                continue
            assert VA not in items and e.get_section_by_name(".gcc_except_table.restart") is None
            items[VA] = (name, *extract(e, name), b"")
            for r, (_, _, _, dest), n in zip(items[VA][2][:5], SPEC[VA][:5], [16, 16, 2048, 19, 16], strict=True):
                sym = r["symbol"]
                if sym.startswith(".LCPI"):
                    label, = e.get_section_by_name(".symtab").get_symbol_by_name(sym)
                    offset = label["st_value"]
                    data = e.get_section(label["st_shndx"]).data()[offset:offset+n]
                else:
                    data = e.get_section_by_name(sym).data()
                assert len(data) == n and data == read(dest, n)
    assert set(items) == {VA}
    return items


def timed_dispatch(fdes, read, ptr):
    p = Path("research/work-items/RE-001-node115-foundation-bucket-run")
    doc = json.loads((p/"records.json").read_text())
    assert doc["target_sha256"] == c.DIGEST
    r, = [r for r in doc["records"] if r["start"] == RUN]
    assert r["end"] == fdes[RUN]["end"] == RUN + 1071
    body = bytes.fromhex((p/"rebuilt.hex").read_text())[r["source_offset"]:][:1071]
    target = read(RUN, 1071)
    assert c.sha(body) == r["source_body_sha256"] and c.sha(target) == r["target_body_sha256"]
    linked = bytearray(body)
    for field, binding in zip(r["relocations"], r["bindings"], strict=True):
        off, dest = field["offset"], binding["destination"]
        assert off == binding["offset"] and field["addend"] == -4
        assert field["kind"] in (2, 4, 9) and body[off:off+4] == bytes(4)
        if "resolved" in binding:
            assert ptr[dest] == binding["resolved"]
        struct.pack_into("<i", linked, off, dest - RUN - off - 4)
    assert linked == target
    print("Prior timed dispatch", hex(RUN), len(r["bindings"]), "placements", c.sha(linked))
    return dict(fde=fdes[RUN], source_sha256=c.sha(body), target_sha256=c.sha(target),
                bindings=r["bindings"])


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
    assert ptr[PANIC] == 0x1680c10 and ptr[PANIC] in fdes
    assert read(ptr[LOC], 19) == b"l1/src/spot_meta.rs"
    assert read(LOC+8, 16) == struct.pack("<QII", 19, 119, 33)
    assert read(0x7bac52, 19) == b"gas_auction_restart"
    assert read(0x453530, 16) == struct.pack("<dd", 0.01, 0.05)
    data = {hex(dest): c.sha(read(dest, n)) for (_, _, _, dest), n
            in zip(SPEC[VA][:5], [16, 16, 2048, 19, 16], strict=True)}
    run = timed_dispatch(fdes, read, ptr)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start, first, pc, stop = 0x3d72dd0, 0x3d72e11, 0x3d72e30, 0x3d72e40
    assert start < first < pc < stop <= fdes[start]["end"]
    code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, stop-start), start)}
    assert code[pc] == ("call", hex(VA))
    assert code[0x3d72e20] == ("mov", "rcx, rbp")
    assert code[0x3d72e23] == ("add", "rbp, 0x50")
    assert code[0x3d72e35] == ("mov", "rax, qword ptr [rsp + 0x78]")
    assert code[0x3d72e3a] == ("cmp", "rax, 2")
    callers = [dict(fde=fdes[start], call=pc, start=first, raw=read(first, stop-first).hex())]
    print(hex(pc), "restart", callers[0]["raw"])
    items = objects(directory/"first", read)
    assert items == objects(directory/"second", read)
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == 555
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
        assert frame[12:] == linked[12:] + bytes(4)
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
        docs[a] = dict(build="gas", symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), lsda=lsda.hex(), relocations=rel, placements=fields,
                       comparison=stats, masked_matches=twins)
        assert twins == [VA]
        docs[a]["source_offset"] = 0
        print("Unique among", sum(row["end"]-v == size for v, row in fdes.items()),
              "equal-size text FDEs, no LSDA")
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], callers=callers,
                              constants=data, timed_dispatch=run, location=ptr[LOC], panic=ptr[PANIC])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
