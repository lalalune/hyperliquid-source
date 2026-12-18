"""Place the RegisterAssetRequest2 Content writer and check its field and variant data."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

VA, SIZE = 0x53A7350, 851
RESUME = 0x63F0A50
SLOTS = {0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64DF4A0: 0x635DE30,
         0x64DF4C0: 0x1680CAB, 0x64E5F98: 0x43BC0C0}
TEXT = {0x92503B: "RegisterAssetRequest2", 0x459EC0: "coin", 0x924B21: "szDecimals",
        0x459BE8: "oraclePx", 0x924B2B: "marginTableId", 0x93A8EF: "MarginMode",
        0x924B5E: "marginMode"}
MODES = {0x93A379: "normal", 0x93A37F: "noCross", 0x93A386: "strictIsolated"}
CLEANUP = "panic_in_cleanup"
SPEC = [
    (0x1d, 9, "_rjem_malloc", 0x64DF480), (0x3b, 2, "anon", 0x92503B),
    (0x59, 2, "anon", 0x459EC0), (0x70, 4, "5field", 0x4FEC390),
    (0x91, 2, "anon", 0x924B21), (0xc4, 9, "grow_one", 0x64E5F98),
    (0x11c, 2, "anon", 0x459BE8), (0x130, 4, "5field", 0x4FED410),
    (0x146, 2, "anon", 0x924B2B), (0x15a, 4, "5field", 0x4FECB90),
    (0x178, 2, ".data.rel.ro..Lswitch.table", 0x64A8108),
    (0x183, 2, ".rodata..Lswitch.table", 0x925610),
    (0x197, 2, "anon", 0x93A8EF), (0x1b6, 2, "anon", 0x924B5E),
    (0x1e0, 9, "grow_one", 0x64E5F98), (0x27e, 4, "content..Content", 0x5B20290),
    (0x2a2, 9, "_rjem_sdallocx", 0x64DF4A0), (0x2c6, 9, "handle_error", 0x64DF498),
    (0x2d1, 4, "content..Content", 0x50F0BE0), (0x2d9, 9, CLEANUP, 0x64DF4C0),
    (0x2e4, 4, "content..Content", 0x50F0BE0), (0x2ec, 9, CLEANUP, 0x64DF4C0),
    (0x2f9, 4, "content..SerializeStruct", 0x53DD1B0), (0x301, 9, CLEANUP, 0x64DF4C0),
    (0x31d, 4, "content..Content", 0x5B20290), (0x341, 9, "_rjem_sdallocx", 0x64DF4A0),
    (0x349, 4, "_Unwind_Resume", RESUME), (0x34f, 9, CLEANUP, 0x64DF4C0),
]


def strings(e, rows, read, ptr):
    tab = e.get_section_by_name(".symtab")

    def check(sym, addr, value):
        start, size = sym["st_value"], sym["st_size"]
        assert e.get_section(sym["st_shndx"]).data()[start:start+size] == value.encode() == read(addr, size)

    for row, (_, _, _, addr) in zip(rows, SPEC, strict=True):
        if addr in TEXT:
            sym, = tab.get_symbol_by_name(row["symbol"])
            check(sym, addr, TEXT[addr])
    sizes = e.get_section_by_name(rows[11]["symbol"]).data()
    assert sizes == read(0x925610, 24) == struct.pack("<3Q", 6, 7, 14)
    table = rows[10]["symbol"]
    assert e.get_section_by_name(table).data() == bytes(24)
    relocs = e.get_section_by_name(".rela" + table).iter_relocations()
    for i, (r, (addr, text)) in enumerate(zip(relocs, MODES.items(), strict=True)):
        assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (8*i, 1, 0)
        assert ptr[0x64A8108 + 8*i] == addr
        check(tab.get_symbol(r["r_info_sym"]), addr, text)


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
    pc = 0x50B2CD2
    edge = read(pc, 10)
    assert fdes[0x50B2CB0]["end"] >= pc+10 and edge[0] == 0xe8
    assert pc+5+c.word(edge, 1) == VA and edge[5:].hex() == "807c24581c"
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    found = []
    for obj in directory.glob("probe.probe.*.o"):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if s.name.startswith(".text.") and "RegisterAssetRequest2" in s.name and s.data_size == SIZE:
                    b, rows, frame, cie = extract(e, s.name)
                    strings(e, rows, read, ptr)
                    lsda = e.get_section_by_name(".gcc_except_table." + s.name[6:]).data()
                    found.append((s.name, b, rows, frame, cie, lsda))
    (name, b, rows, frame, cie, lsda), = found
    target = read(VA, SIZE)
    fields = [(*row, -4) for row in SPEC]
    placed = c.place(VA, b, rows, fields, target)
    operands(VA, target, fields)
    refs = {}
    for row, (_, kind, _, dst) in zip(rows, SPEC, strict=True):
        assert refs.setdefault(row["symbol"], dst) == dst
        if kind == 4:
            assert dst in fdes or dst == RESUME
    stats = c.compare(b, target, rows)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 742
    f = fdes[VA]
    linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
    assert f["end"] == VA+SIZE and read(f["end"], 13) == b"\xcc"*13
    assert f["fde"]+4-c.word(linked, 4) == f["cie"] and f["fde"]+8+c.word(linked, 8) == VA
    assert c.word(frame, 12) == c.word(linked, 12) == SIZE
    assert frame[16] == linked[16] == 4 and frame[21:] == linked[21:]
    assert cie[:19] == common[:19] and cie[23:] == common[23:]
    assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
    assert read(f["lsda"], len(lsda)) == lsda
    twins = [v for v, row in fdes.items() if row["end"]-v == SIZE and
             c.compare(b, read(v, SIZE), rows)["relocation_qualified"]]
    assert twins == [0x28DDB10, VA]
    twin = read(twins[0], SIZE)
    assert twins[0] + 0x74 + c.word(twin, 0x70) == 0x250FE70
    try:
        c.place(twins[0], b, rows, fields, twin)
    except AssertionError:
        print("Rejected other field destinations at", hex(twins[0]))
    else:
        raise ValueError("other copy accepted")

    support = {}
    for obj in sorted(directory.glob("probe.probe.*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            tab = e.get_section_by_name(".symtab")
            for i in [3, 7, 9, 15, 18, 22]:
                addr = SPEC[i][3]
                raw = read(addr, fdes[addr]["end"] - addr)
                for sym in tab.get_symbol_by_name(rows[i]["symbol"]) or []:
                    if not sym["st_size"]:
                        continue
                    section = e.get_section(sym["st_shndx"])
                    code, references, _, _ = extract(e, section.name)
                    result = dict(extent=len(raw), compiled=len(code), source_sha256=c.sha(code),
                                  target_sha256=c.sha(raw))
                    if i in (15, 18, 22):
                        sub = c.compare(code, raw, references)
                        assert sub["relocation_qualified"]
                        result.update(source=code.hex(), relocations=references, comparison=sub)
                    else:
                        assert len(code) != len(raw)
                        if i in (3, 7):
                            assert code == bytes.fromhex("e900000000")
                            jump, = references
                            assert (jump["offset"], jump["kind"], jump["addend"]) == (1, 4, -4)
                            assert "15serialize_field" in jump["symbol"]
                            result["jump"] = jump
                    assert addr not in support
                    support[addr] = result
    assert len(support) == 6
    for obj in sorted(directory.glob("probe.*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            tab = e.get_section_by_name(".symtab")
            for addr in (0x4FEC390, 0x4FED410):
                result = support[addr]
                name_of_field = result["jump"]["symbol"]
                for sym in tab.get_symbol_by_name(name_of_field) or []:
                    if not sym["st_size"]:
                        continue
                    section = e.get_section(sym["st_shndx"])
                    code, references, _, _ = extract(e, section.name)
                    sub = c.compare(code, read(addr, result["extent"]), references)
                    print("forwarded", hex(addr), sub["raw_equal_bytes"], "of", len(code),
                          "residual", len(sub["non_relocation_difference_offsets"]))
                    assert sub["relocation_qualified"] and "forwarded" not in result
                    result["forwarded"] = dict(source=code.hex(), relocations=references, comparison=sub)
    assert all("forwarded" in support[addr] for addr in (0x4FEC390, 0x4FED410))
    for addr, result in sorted(support.items()):
        print(hex(addr), result["compiled"], "vs", result["extent"],
              result.get("comparison", {}).get("raw_equal_bytes", "unequal extent"), "support only")
    for i in range(SIZE + len(fields)):
        damaged = bytearray(target)
        expected = fields.copy()
        if i < SIZE:
            damaged[i] ^= 1
        else:
            off, k, role, dst, add = fields[i-SIZE]
            expected[i-SIZE] = (off, k, role, dst+1, add)
        try:
            c.place(VA, b, rows, expected, damaged)
        except AssertionError:
            continue
        raise ValueError(f"accepted mutation {i}")
    print(hex(VA), "742/851 raw, 739/739 non-relocation bytes, 28 placed, CFI, LSDA bytes", len(lsda))
    print("masked hits", list(map(hex, twins)), "rejected mutations", SIZE+len(fields))
    r = dict(symbol=name, start=VA, end=f["end"], fde=f, source_body_sha256=c.sha(b),
             target_body_sha256=c.sha(target), placed_sha256=placed, target_hex=target.hex(),
             source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
             target_cie=common.hex(), lsda=lsda.hex(), relocations=rows, placements=fields,
             comparison=stats, masked_matches=twins, source_offset=0)
    return b, dict(target_sha256=c.DIGEST, records=[r], caller=[pc, edge.hex()],
                   slots=SLOTS, strings=TEXT, margin_modes=MODES, support=dict(sorted(support.items())))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
