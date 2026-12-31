"""RE-004 #3908. Verify node #115 fee routing and the bounded counter."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

DIST = 0x4479590
SLOTS = {0x64E7918: DIST, 0x64E4EA8: 0x4524E40, 0x64E00C0: 0x1681DE0}
CALLERS = [(0x44859A0, 0x4486584)]
SPEC = [
    (0x88, 4, "6credit6credit", 0x4477930), (0x105, 2, ".LCPI", 0x4543C0),
    (0x226, 4, "9tree_next", 0x37C7260), (0x26a, 2, ".LCPI", 0x459808),
    (0x278, 2, ".LCPI", 0x459360), (0x286, 2, ".LCPI", 0x458E50),
    (0x2b7, 4, "6credit6credit", 0x4477930), (0x2d4, 2, ".LCPI", 0x459808),
    (0x2e0, 2, ".LCPI", 0x459360), (0x2ec, 2, ".LCPI", 0x458E50),
    (0x31d, 2, ".data.rel.ro.", 0x648BA50), (0x323, 9, "report", 0x64E4EA8),
    (0x344, 4, "6credit6credit", 0x4477930), (0x373, 2, ".LCPI", 0x459808),
    (0x381, 2, ".LCPI", 0x459360), (0x395, 2, ".LCPI", 0x459360),
    (0x3a6, 2, ".LCPI", 0x458E50), (0x44a, 2, ".data.rel.ro.", 0x648BA50),
    (0x456, 9, "report", 0x64E4EA8), (0x46c, 2, ".data.rel.ro.", 0x648B9C0),
    (0x478, 9, "report", 0x64E4EA8), (0x484, 2, ".data.rel.ro.", 0x6493650),
    (0x48a, 9, "panic_const_neg_overflow", 0x64E00C0)]


def main(directory, write):
    path = c.ROOT / "artifacts/node/115/hl-node"
    image = path.read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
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
    callers = {}
    for start, pc in CALLERS:
        assert start <= pc < pc+6 <= fdes[start]["end"]
        call = read(pc, 6)
        assert call[:2] == b"\xff\x15" and pc+6+c.word(call, 2) == 0x64E7918
        callers[hex(pc)] = [start, call.hex()]
    locations = {}
    for addr, suffix, line, col in [(0x648BA50, b"l1/src/qtys/impl_ntl.rs", 70, 1),
                                    (0x648B9C0, b"l1/src/qtys/mod.rs", 834, 1),
                                    (0x6493650, b"library/core/src/num/mod.rs", 418, 5)]:
        n, l, k = struct.unpack("<QII", read(addr+8, 16))
        file = read(ptr[addr], n)
        assert file.endswith(suffix) and (l, k) == (line, col)
        locations[hex(addr)] = [file.decode(), l, k]

    def qualify(e, section, a, size, equal, spec):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, -4) for row in spec]
        placed = c.place(a, b, rel, fields, target)
        operands(a, target, fields)
        assert all(addr in fdes for _, kind, _, addr, _ in fields if kind == 4)
        stats = c.compare(b, target, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"]+4-c.word(linked, 4) == f["cie"]
        assert f["fde"]+8+c.word(linked, 8) == a
        assert c.word(frame, 12) == c.word(linked, 12) == size
        ls = e.get_section_by_name(".gcc_except_table." + section[6:])
        assert ls is None and f["lsda"] is None
        assert linked[12:] == frame[12:] and cie == common
        lsda = b""
        twins = [v for v, row in fdes.items() if row["end"]-v == size and
                 c.compare(b, read(v, size), rel)["relocation_qualified"]]
        assert a in twins
        for i in range(size + len(fields)):
            damaged = bytearray(target)
            expected = fields.copy()
            if i < size:
                damaged[i] ^= 1
            else:
                off, k, role, dst, add = fields[i-size]
                expected[i-size] = (off, k, role, dst+1, add)
            try:
                c.place(a, b, rel, expected, damaged)
            except AssertionError:
                continue
            raise ValueError(f"accepted mutation {a:#x} {i}")
        print(hex(a), equal, "/", size, "raw,", len(rel), "placed, CFI checked, LSDA bytes", len(lsda),
              "masked matches", len(twins), "mutations rejected", size + len(fields))
        return b, dict(symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(target), placed_sha256=placed, target_hex=target.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), lsda=lsda.hex(), relocations=rel, placements=fields,
                       comparison=stats, masked_matches=twins)

    matches = []
    for obj in directory.glob("credit.credit.*.rcgu.o"):
        with obj.open("rb") as stream:
            if ELFFile(stream).get_section_by_name(".text.dist"):
                matches.append(obj)
    obj, = matches
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        raw, root = qualify(e, ".text.dist", DIST, 1166, 1075, SPEC)
        assert root["masked_matches"] == [DIST]
        root["source_offset"] = 0
        refs = [r["symbol"] for r in root["relocations"]]
        # No one-symbol-to-multiple-locations placement, even for the cold reports.
        symbols = {}
        data = {}
        for ref, (_, kind, _, dst) in zip(refs, SPEC, strict=True):
            assert symbols.setdefault(ref, dst) == dst
            if ref.startswith(".LCPI"):
                sym, = e.get_section_by_name(".symtab").get_symbol_by_name(ref)
                pos = sym["st_value"]
                n = 16 if dst == 0x4543C0 else 8
                buf = e.get_section(sym["st_shndx"]).data()[pos:pos+n]
                assert buf == read(dst, n)
                data[hex(dst)] = buf.hex()
        assert refs[10] == refs[17] != refs[19]
        assert read(0x4543C0, 16) == bytes([254])*16
        assert read(0x459808, 8) == struct.pack("<d", -(2.0**63))
        assert read(0x459360, 8) == struct.pack("<d", 2.0**63)
        assert read(0x458E50, 8) == struct.pack("<d", 2.0**63 - 1024)
        gaps = {}
        for i in (0, 2):
            addr = SPEC[i][3]
            buf = e.get_section_by_name(refs[i]).data()
            dest = read(addr, fdes[addr]["end"]-addr)
            assert len(buf) != len(dest)
            gaps[hex(addr)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
            print(hex(addr), len(buf), "vs", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[root], gaps=gaps,
                   callers=callers, relative=SLOTS, locations=locations, data=data)
    for file, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
