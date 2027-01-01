"""Static #115 reconstruction of the capped spot order and two support bodies."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

VA, SCALE, DROP = 0x449BD50, 0x434F580, 0x44DF210
FREE, RESUME = 0x64DF4A0, 0x63F0A50
SLOTS = {0x64E7F30: VA, 0x64E4EF0: SCALE, FREE: 0x635DE30,
         0x64DF620: 0x1680CBF, 0x64DF830: 0x1680C10}
LOCATIONS = {0x648BFC0: (590, 25), 0x6476A48: (1206, 57), 0x64768D8: (119, 33)}


def frees(*offsets):
    return [(off, 9, "_rjem_sdallocx", FREE) for off in offsets]


SPEC = {
    VA: [(0x41, 9, "wei_to_size", 0x64E4EF0), *frees(0xb8, 0xe3, 0x10d, 0x13e),
         (0x153, 9, "memcpy", 0x64DF508), (0x1b2, 2, ".data.rel.ro.", 0x648BFC0),
         (0x1bb, 9, "panic_bounds_check", 0x64DF620), (0x1ca, 4, "drop_in_place", DROP),
         (0x1d2, 4, "_Unwind_Resume", RESUME)],
    DROP: frees(0x27, 0x55, 0x79, 0xad),
    SCALE: [(0xbd, 2, ".data.rel.ro.", 0x6476A48), (0xc3, 9, "unwrap_failed", 0x64DF830),
            (0xd2, 2, ".data.rel.ro.", 0x64768D8), (0xd8, 9, "unwrap_failed", 0x64DF830)]
}


def objects(directory):
    result = {}
    for obj in sorted(directory.glob("libcap.probe.*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for section in e.iter_sections():
                name = section.name
                if name == ".text.order":
                    a = VA
                elif name == ".text.wei_to_size":
                    a = SCALE
                elif name.startswith(".text.") and "drop_in_place" in name and "probe..Rec" in name:
                    a = DROP
                else:
                    continue
                assert a not in result
                lsda = e.get_section_by_name(".gcc_except_table." + name[6:])
                result[a] = (name, *extract(e, name), lsda.data() if lsda else b"")
    assert result.keys() == SPEC.keys()
    assert result[VA][2][8]["symbol"] == result[DROP][0]
    return result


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
    for start in (0x2C80670, 0x5A31270):
        assert fdes[start]["end"] == start+973
        code = {pc: (m, op) for pc, _, m, op in md.disasm_lite(read(start, 973), start)}
        pc = start + 0x341
        assert code[start+0x23b] == ("cmp", "r8, 1") and code[start+0x23f] == ("adc", "r8, 0")
        edge = read(pc, 6)
        assert code[pc][0] == "call" and edge[:2] == b"\xff\x15"
        assert pc+6+c.word(edge, 2) == 0x64E7F30
        callers.append((pc, edge.hex()))
        print(hex(pc), "call via", hex(0x64E7F30), "to", hex(VA))
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
        r, = [r for r in e.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64DF508]
        assert r["r_info_type"] == 6 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy"
    items = objects(directory/"first")
    assert items == objects(directory/"second")
    docs = {}
    for a, (section, b, rel, frame, cie, lsda) in items.items():
        size = len(b)
        fields = [(*row, -4) for row in SPEC[a]]
        f = fdes[a]
        assert size == f["end"]-a == {VA: 470, SCALE: 220, DROP: 185}[a]
        dest = read(a, size)
        placed = c.place(a, b, rel, fields, dest)
        if a == DROP:
            operands(a, dest, fields[:-1])
            assert dest[0xab:0xad] == bytes.fromhex("ff25")
            assert a+0xb1+c.word(dest, 0xad) == FREE
        else:
            operands(a, dest, fields)
        stats = c.compare(b, dest, rel)
        assert stats["relocation_qualified"]
        equal = stats["raw_equal_bytes"]
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"] + 8 + c.word(linked, 8) == a and f["fde"] + 4 - c.word(linked, 4) == f["cie"]
        assert c.word(frame, 12) == c.word(linked, 12) == size
        if a == VA:
            assert frame[16] == linked[16] == 4 and frame[21:] == linked[21:]
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert lsda == read(f["lsda"], 28)
            assert lsda[:25].hex() == "ffff01153c09c1030045ea020000af0310c10300bf03170000"
        else:
            assert f["lsda"] is None and not lsda and cie == common
            assert frame[12:] == linked[12:] + bytes(4 if a == SCALE else 0)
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
                  "equal-size text FDEs. LSDA", lsda.hex())
        else:
            docs[a]["source_hex"] = b.hex()
    return items[VA][1], dict(target_sha256=c.DIGEST, records=[docs[VA]], slots=SLOTS,
                              callers=callers, locations=LOCATIONS, support=[docs[SCALE], docs[DROP]])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
