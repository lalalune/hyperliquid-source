"""Follow the compiled node #115 interest gate to its price map and clone."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-004-interest-limit-115")
sys.path.insert(0, str(BASE))
from compare import ELFFile, GATE, RESUME, SPEC, c, extract, operands

CLONE, MAP, SMALL, SHRINK = 0x3DC86B0, 0x3CC57C0, 0x436CA00, 0x4563240
RELATIVE = {0x64DF498: 0x141E264, 0x64DF480: 0x6355830, 0x64DF590: 0x63577F0,
            0x64DF588: 0x635A7A0, 0x64DF4A0: 0x635DE30, 0x64E9230: 0x36F0B40}
DYNAMIC = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64EE178: "_Unwind_Resume"}
CHECK = {
    CLONE: (292, 276, [
        (0x21, 9, "handle_error", 0x64DF498), (0x3b, 9, "_rjem_malloc", 0x64DF480),
        (0x54, 9, "_rjem_mallocx", 0x64DF590), (0x120, 9, "handle_error", 0x64DF498)]),
    MAP: (440, 418, [
        (0x4c, 4, "shrink_to", SHRINK), (0x88, 4, "insertion_sort_shift_left", SMALL),
        (0x14e, 4, "FromIterator", 0x387C5A0), (0x179, 9, "driftsort_main", 0x64E9230),
        (0x1ac, 9, "_rjem_sdallocx", 0x64DF4A0), (0x1b4, 4, "_Unwind_Resume", RESUME)]),
    SMALL: (118, 118, []),
    SHRINK: (334, 302, [
        (0x6a, 9, "memcpy", 0x64DF508), (0x88, 9, "memcpy", 0x64DF508),
        (0xcb, 9, "memmove", 0x64DF568), (0xf7, 9, "_rjem_realloc", 0x64DF588),
        (0x10a, 9, "handle_error", 0x64DF498), (0x11b, 9, "_rjem_sdallocx", 0x64DF4A0),
        (0x142, 4, "Guard", 0x451FEF0), (0x14a, 4, "_Unwind_Resume", RESUME)])}


def find(objects, symbol):
    section = symbol if symbol.startswith(".text.") else ".text." + symbol
    matches = []
    for obj in objects:
        with obj.open("rb") as file:
            e = ELFFile(file)
            for sym in e.get_section_by_name(".symtab").get_symbol_by_name(section[6:]) or []:
                idx = sym["st_shndx"]
                if idx == "SHN_UNDEF":
                    continue
                sec = e.get_section(idx)
                assert sym["st_info"]["type"] == "STT_FUNC"
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                # LLVM can alias both insertion-sort specializations.
                if sec.name != section:
                    assert "insertion_sort_shift_left" in section and "insertion_sort_shift_left" in sec.name
                table = e.get_section_by_name(".gcc_except_table." + sec.name[6:])
                matches.append((*extract(e, sec.name), table.data() if table else b""))
    result, = matches
    return result


def main(path, write):
    target = c.ROOT / "artifacts/node/115/hl-node"
    image = target.read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 node #115 Linux x86-64", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    with target.open("rb") as file:
        e = ELFFile(file)
        text = e.get_section_by_name(".text")
        assert text["sh_addr"] - text["sh_offset"] == 4096
        rels = {r["r_offset"]: r for s in (".rela.dyn", ".rela.plt")
                for r in e.get_section_by_name(s).iter_relocations()}
        for slot, addr in RELATIVE.items():
            r = rels[slot]
            assert r["r_info_type"] == 8 and r["r_addend"] == addr and addr in fdes
        for slot, name in DYNAMIC.items():
            r = rels[slot]
            assert r["r_info_type"] == (7 if slot == 0x64EE178 else 6)
            assert e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name
    assert image[RESUME-4096:RESUME-4094] == b"\xff\x25"
    assert RESUME+6+c.word(image, RESUME-4094) == 0x64EE178

    def body(a):
        return image[a-4096:fdes[a]["end"]-4096]

    objects = sorted(path.glob("gate.gate.*.rcgu.o")) + sorted(path.glob("gate.sort.*.rcgu.o"))
    gate, edges, _, _, table = find(objects, "gate")
    original = json.loads((BASE / "records.json").read_text())["records"][0]
    assert gate == (BASE / "bodies.bin").read_bytes() and table.hex() == original["lsda"]
    assert c.place(GATE, gate, edges, [(*r, -4) for r in SPEC], body(GATE)) == original["placed_sha256"]
    symbols = {CLONE: edges[1]["symbol"], MAP: edges[2]["symbol"]}
    records = []
    gaps = {}
    for a, (size, raw, spec) in CHECK.items():
        b, rel, frame, cie, lsda = find(objects, symbols[a])
        if a == MAP:
            symbols[SHRINK], symbols[SMALL] = rel[0]["symbol"], rel[1]["symbol"]
            for index, addr in ((2, 0x387C5A0), (3, 0x36F0B40)):
                other = find(objects, rel[index]["symbol"])[0]
                assert len(other) != len(body(addr))
                gaps[hex(addr)] = [len(other), len(body(addr)), c.sha(other), c.sha(body(addr))]
                print(hex(addr), len(other), "vs", len(body(addr)), "unmatched")
        dest = body(a)
        assert len(dest) == len(b) == size
        fields = [(*r, -4) for r in spec]
        placed = c.place(a, b, rel, fields, dest)
        operands(a, dest, fields)
        assert all(d == RESUME or d in fdes for _, k, _, d, _ in fields if k == 4)
        stats = c.compare(b, dest, rel)
        assert stats["raw_equal_bytes"] == raw and (b == dest or stats["relocation_qualified"])
        f = fdes[a]
        linked, common = [c.frame(image, f[k]) for k in ("fde", "cie")]
        assert f["fde"]+4-c.word(linked, 4) == f["cie"]
        assert f["fde"]+8+c.word(linked, 8) == a
        assert c.word(frame, 12) == c.word(linked, 12) == size
        if a in (MAP, SHRINK):
            assert frame[16] == linked[16] == 4 and lsda
            assert frame[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
        else:
            assert not lsda and f["lsda"] is None and linked[12:] == frame[12:] and cie == common
        twins = [v for v, row in fdes.items() if row["end"]-v == size and
                 c.compare(b, body(v), rel)["relocation_qualified"]]
        assert a in twins
        for i in range(size + len(fields)):
            damage = bytearray(dest)
            changed = fields.copy()
            if i < size:
                damage[i] ^= 1
            else:
                off, kind, part, addr, addend = fields[i-size]
                changed[i-size] = (off, kind, part, addr+1, addend)
            try:
                c.place(a, b, rel, changed, damage)
            except AssertionError:
                continue
            raise ValueError(f"accepted mutation {a:#x} {i}")
        print(hex(a), raw, "/", size, "raw,", len(rel), "placed, CFI checked, LSDA bytes",
              len(lsda), "masked matches", len(twins), "mutations rejected", size+len(fields))
        records.append(dict(symbol=symbols[a], fde=f, source_hex=b.hex(), target_hex=dest.hex(),
                            comparison=stats, placed_sha256=placed, relocations=rel, placements=fields,
                            source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                            target_cie=common.hex(), lsda=lsda.hex(), masked_matches=twins))
    result = dict(target_sha256=c.DIGEST, caller=GATE, caller_sha256=c.sha(gate),
                  gate_edges=edges, relative=RELATIVE, dynamic=DYNAMIC, support=records, gaps=gaps)
    payload = (json.dumps(result, indent=2)+"\n").encode()
    out = HERE / "records.json"
    if write:
        out.write_bytes(payload)
    assert out.read_bytes() == payload
    print(out.name, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
