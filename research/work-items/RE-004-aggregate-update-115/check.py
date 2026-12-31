"""Place node #115 quantity notification and check two dependency bodies."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-genesis-existing-115"))
from verify import c, check_operands

VA = 0x4483500
HASH = 0x47172C0
WRITE = 0x45927A0
FIELDS = [
    (0x1A, 4, "6lookup", 0x4717860, -4),
    (0x65, 4, "4hash17h", HASH, -4),
    (0x75, 4, "4find", 0x3ED2D10, -4),
    (0x26F, 2, ".data.rel.ro.", 0x648BA68, -4),
    (0x27A, 9, "5alert", 0x64E4EA8, -4),
    (0x2A8, 2, ".data.rel.ro.", 0x648BA68, -4),
    (0x2B6, 9, "5alert", 0x64E4EA8, -4),
    (0x2D5, 2, ".data.rel.ro.", 0x648BB70, -4),
    (0x2E7, 9, "5alert", 0x64E4EA8, -4),
    (0x30E, 2, ".data.rel.ro.", 0x648BB70, -4),
    (0x323, 9, "5alert", 0x64E4EA8, -4),
    (0x34D, 2, ".data.rel.ro.", 0x6493B48, -4),
    (0x35C, 9, "panic_bounds_check", 0x64DF620, -4),
]


def extract(e, section):
    tab = e.get_section_by_name(".symtab")
    name = section.removeprefix(".text.")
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


def main(obj, write):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sections = {s["name"]: s for s in c.sections(image)}

    def read(a, n):
        sec, = [s for s in sections.values() if s["address"] and
                s["address"] <= a and a+n <= s["address"]+s["size"]]
        p = a - sec["address"] + sec["offset"]
        return image[p:p+n]

    rela = sections[".rela.dyn"]
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    bindings = {0x64E4EA8: 0x4524E40, 0x64DF620: 0x1680CBF}
    assert all(ptr[k] == dst and dst in fdes for k, dst in bindings.items())
    descriptors = {}
    for a, path, line, col in [(0x648BA68, b"l1/src/qtys/impl_ntl.rs", 26, 1),
                               (0x648BB70, b"l1/src/qtys/impl_sz.rs", 9, 1),
                               (0x6493B48, b"indexmap/src/map.rs", 820, 30)]:
        n, l, k = struct.unpack("<QII", read(a+8, 16))
        filename = read(ptr[a], n)
        assert filename.endswith(path) and (l, k) == (line, col)
        descriptors[hex(a)] = [hex(ptr[a]), path.decode(), n, c.sha(filename), l, k]
    pc = 0x4207061
    assert fdes[0x4206F70]["end"] == 0x4207104
    call = read(pc, 5)
    assert call[0] == 0xE8 and pc + 5 + c.word(call, 1) == VA

    def qualify(e, a, section, fields, size, equal):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size and f["lsda"] is None
        dest = read(a, size)
        placed = c.place(a, b, rel, fields, dest)
        check_operands(a, dest, fields)
        assert all(addr in fdes for _, kind, _, addr, _ in fields if kind == 4)
        stats = c.compare(b, dest, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
        linked = c.frame(image, f["fde"])
        assert linked[12:] == frame[12:] and cie == c.frame(image, f["cie"])
        assert c.word(frame, 12) == size and f["fde"] + 8 + c.word(linked, 8) == a
        assert f["fde"] + 4 - c.word(linked, 4) == f["cie"]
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
        return b, dict(symbol=section, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), cie=cie.hex(),
                       relocations=rel, placements=fields, comparison=stats, masked_matches=twins)

    with obj.open("rb") as stream:
        e = ELFFile(stream)
        raw, record = qualify(e, VA, ".text.update", FIELDS, 864, 818)
        assert record["masked_matches"] == [VA]
        record["source_offset"] = 0
        record["caller"] = {hex(pc): read(pc-48, 53).hex()}
        syms = [r["symbol"] for r in record["relocations"]]
        assert syms[3] == syms[5] and syms[7] == syms[9]
        assert len({syms[3], syms[7], syms[11]}) == 3
        assert syms[4] == syms[6] == syms[8] == syms[10]
        h, hashed = qualify(e, HASH, syms[1], [(0x7C, 4, "Hasher5write", WRITE, -4)], 371, 367)
        w, writer = qualify(e, WRITE, hashed["relocations"][0]["symbol"], [], 471, 471)
        hashed["source_hex"] = h.hex()
        writer["source_hex"] = w.hex()
    records = dict(target_sha256=c.DIGEST, records=[record], support=[hashed, writer],
                   relative_bindings=bindings, locations=descriptors)
    for file, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
