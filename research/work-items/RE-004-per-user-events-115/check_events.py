"""Compare the per-user event loop, caller, unwind information and cleanup."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

VA, SIZE = 0x51FBF70, 1125
RESUME = 0x63F0A50
SLOTS = {0x64EBC38: VA, 0x64DF4A0: 0x635DE30, 0x64DF4C0: 0x1680CAB,
         0x64E8BC0: 0x2F145C0, 0x64E0990: 0x1629690, 0x64E8BD8: 0x2F14860}
FREE = "_rjem_sdallocx"
SPEC = [
    (0xe3, 9, FREE, 0x64DF4A0), (0x21e, 4, "dying_next", 0x51DCBD0),
    (0x28b, 9, "build", 0x64E8BC0), (0x2a0, 9, "now", 0x64E0990),
    (0x2ac, 9, "convert", 0x64E8BD8), (0x2da, 9, "memcpy", 0x64DF508),
    (0x312, 4, "4send", 0x51CAB10), (0x32f, 9, FREE, 0x64DF4A0),
    (0x34c, 9, FREE, 0x64DF4A0), (0x380, 9, FREE, 0x64DF4A0),
    (0x3ab, 9, FREE, 0x64DF4A0), (0x3c7, 4, "dying_next", 0x51DCBD0),
    (0x417, 4, "dying_next", 0x51DCBD0), (0x449, 4, "probe..Event", 0x51C44D0),
    (0x453, 4, "probe..Iter", 0x51AEF40), (0x45b, 4, "_Unwind_Resume", RESUME),
    (0x461, 9, "panic_in_cleanup", 0x64DF4C0),
]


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
    # Recheck the builder location from RE-001-node115-loc-edge-2f14821.
    assert fdes[SLOTS[0x64E8BC0]]["end"] == 0x2F14856
    assert read(0x2F14821, 7) == bytes.fromhex("488d0570cf5403")
    loc = 0x2F14828 + c.word(read(0x2F14821, 7), 3)
    assert loc == 0x6461798 and ptr[loc] == 0x432B6F
    assert read(loc+8, 16) == struct.pack("<QII", 19, 590, 25)
    assert read(ptr[loc], 19) == b"l1/src/spot_meta.rs"
    pc = 0x54ADDBA
    edge = read(pc, 6)
    assert 0x54A9C70 <= pc < pc+6 <= fdes[0x54A9C70]["end"]
    assert edge[:2] == bytes.fromhex("ff15") and pc+6+c.word(edge, 2) == 0x64EBC38
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
        r, = [r for r in e.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64DF508]
        assert r["r_info_type"] == 6 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy"
    found = []
    for obj in directory.glob("probe.probe.*.o"):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if s.name == ".text.emit" and s.data_size == SIZE:
                    b, rows, frame, cie = extract(e, s.name)
                    lsda = e.get_section_by_name(".gcc_except_table." + s.name[6:]).data()
                    found.append((s.name, b, rows, frame, cie, lsda))
    (name, b, rows, frame, cie, lsda), = found
    target = read(VA, SIZE)
    fields = [(*row, -4) for row in SPEC]
    placed = c.place(VA, b, rows, fields, target)
    # The absent-sink deque arm tail-jumps to sdallocx. Other fields are calls.
    assert target[0xe1:0xe3] == bytes.fromhex("ff25")
    assert VA+0xe7+c.word(target, 0xe3) == 0x64DF4A0
    operands(VA, target, fields[1:])
    refs = {}
    for row, (_, kind, _, dst) in zip(rows, SPEC, strict=True):
        assert refs.setdefault(row["symbol"], dst) == dst
        if kind == 4:
            assert dst in fdes or dst == RESUME
    stats = c.compare(b, target, rows)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 1057
    f = fdes[VA]
    linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
    assert f["end"] == VA+SIZE and read(f["end"], 11) == b"\xcc"*11
    assert f["fde"]+4-c.word(linked, 4) == f["cie"] and f["fde"]+8+c.word(linked, 8) == VA
    assert c.word(frame, 12) == c.word(linked, 12) == SIZE
    assert frame[16] == linked[16] == 4 and frame[21:] == linked[21:]
    assert cie[:19] == common[:19] and cie[23:] == common[23:]
    assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
    assert read(f["lsda"], len(lsda)) == lsda
    twins = [v for v, row in fdes.items() if row["end"]-v == SIZE and
             c.compare(b, read(v, SIZE), rows)["relocation_qualified"]]
    print("equal-size text FDEs", sum(row["end"]-v == SIZE for v, row in fdes.items()))
    assert twins == [VA]
    support = {}
    for obj in sorted(directory.glob("probe.probe.*.o")):
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            for i in (1, 13, 14):
                addr = SPEC[i][3]
                raw = read(addr, fdes[addr]["end"] - addr)
                symbol = rows[i]["symbol"]
                section = e.get_section_by_name(symbol) or e.get_section_by_name(".text." + symbol)
                if section is None:
                    continue
                code, references, _, _ = extract(e, section.name)
                sub = c.compare(code, raw, references)
                print(hex(addr), len(code), "vs", len(raw), sub["raw_equal_bytes"], "support only")
                assert addr not in support and sub["relocation_qualified"] == (i != 1)
                if i == 1:
                    print("tree residual", len(sub["non_relocation_difference_offsets"]))
                support[addr] = dict(source=code.hex(), target_sha256=c.sha(raw),
                                     relocations=references, comparison=sub)
                if i != 1:
                    calls = ([(21, 9, FREE, 0x64DF4A0, -4), (42, 9, FREE, 0x64DF4A0, -4),
                              (69, 9, FREE, 0x64DF4A0, -4)] if i == 13 else
                             [(43, 9, FREE, 0x64DF4A0, -4), (71, 4, "dying_next", 0x51DCBD0, -4)])
                    support[addr].update(placements=calls, placed_sha256=c.place(addr, code, references, calls, raw))
    assert len(support) == 3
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
    print(hex(VA), "1057/1125 raw, 1057/1057 non-relocation bytes, 17 placed, CFI, LSDA bytes", len(lsda))
    print("masked hits", list(map(hex, twins)), "rejected mutations", SIZE+len(fields))
    r = dict(symbol=name, start=VA, end=f["end"], fde=f, source_body_sha256=c.sha(b),
             target_body_sha256=c.sha(target), placed_sha256=placed, target_hex=target.hex(),
             source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
             target_cie=common.hex(), lsda=lsda.hex(), relocations=rows, placements=fields,
             comparison=stats, masked_matches=twins, source_offset=0)
    return b, dict(target_sha256=c.DIGEST, records=[r], caller=[pc, edge.hex()],
                   slots=SLOTS, support=dict(sorted(support.items())))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, c.sha(data))
