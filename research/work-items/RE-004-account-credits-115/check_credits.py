"""RE-004 #3908. Verify node #115 signed and unsigned account updates."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

import capstone

DEBIT = 0x447DB40
SIGNED, UNSIGNED = 0x4477930, 0x4472EA0
SLOTS = {0x64E7170: DEBIT, 0x64E4EA8: 0x4524E40, 0x64DF6A0: 0x1680C30,
         0x64DF520: 0x1681DA0, 0x64DF620: 0x1680CBF}
HASH, WRITE, FIND = 0x4717440, 0x45927A0, 0x3EE6740
COMMON = [(4, "4hash17h", HASH), (4, "4find17h", FIND), (4, "6create", 0x4717ED0),
          (9, "memcmp", 0x64DFB50), (4, "3put", 0x3708FC0), (4, "6remove", 0x3903190),
          (9, "memcmp", 0x64DFB50), (4, "3put", 0x3708FC0),
          (2, ".data.rel.ro.", 0x648B9C0), (9, "alert", 0x64E4EA8)]
CONVERSION = [(2, ".rodata.", 0x7D3212), (2, ".data.rel.ro.", 0x648C598),
              (2, ".data.rel.ro.", 0x648BA38), (9, "unwrap_failed", 0x64DF6A0)]
OFFSETS = {
    DEBIT: [0x48,0x7c,0xc8,0x11f,0x204,0x256,0x29b,0x37f,0x3bf,0x3cb,
            0x3da,0x3e1,0x3e8,0x3f8],
    SIGNED: [0x45,0x79,0xbd,0x10b,0x1f4,0x23f,0x288,0x36e,0x3ac,0x3b8],
    UNSIGNED: [0x48,0x7c,0xc8,0x11f,0x204,0x256,0x29b,0x37f,0x3bd,0x3c9,
               0x3d8,0x3df,0x3e6,0x3f6]}
PROBE = [(0xf2,2,".data.rel.ro.",0x647A958), (0xf8,9,"add_overflow",0x64DF520),
         (0x115,2,".data.rel.ro.",0x647A970), (0x11b,9,"add_overflow",0x64DF520),
         (0x122,2,".data.rel.ro.",0x647A850), (0x12b,9,"bounds_check",0x64DF620),
         (0x132,2,".data.rel.ro.",0x647A940), (0x138,9,"add_overflow",0x64DF520)]


def check_code(a, target, fields):
    operands(a, target, [row for row in fields if row[2] != "memcmp"])
    if a in OFFSETS:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        ins = list(md.disasm(target, a))
        ends = {i.address + i.size:i for i in ins}
        for off, kind, part, dst, _ in fields:
            if part == "memcmp":
                end = a + off + 4
                i = ends[end]
                assert kind == 9 and i.mnemonic == "mov" and i.op_str.startswith("r14, qword ptr [rip")
                assert i.disp_offset == i.size - 4 and end+i.disp == dst
        assert [i.address for i in ins if i.mnemonic == "call" and i.op_str == "r14"] == (
            [0x4477A86, 0x4477C06] if a == SIGNED else
            [0x4473006, 0x4473186] if a == UNSIGNED else [0x447DCA6, 0x447DE26])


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
    for start, pc, dst in [(0x44AE810, 0x44AEDDD, UNSIGNED),
                           *((0x4479590, i, SIGNED) for i in (0x4479617, 0x4479846, 0x44798D3))]:
        assert start <= pc < pc+5 <= fdes[start]["end"]
        call = read(pc, 5)
        assert call[0] == 0xe8 and pc+5+c.word(call, 1) == dst
        callers[hex(pc)] = [start, call.hex(), dst]
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        syms = elf.get_section_by_name(".dynsym")
        ix, = [info>>32 for a, info, add in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
               if a == 0x64DFB50 and info & 0xffffffff == 6 and add == 0]
        assert syms.get_symbol(ix).name == "memcmp"
    call = read(0x44AED93,6)
    assert 0x44AED99 <= fdes[0x44AE810]["end"]
    assert call[:2] == b"\xff\x15" and 0x44AED99+c.word(call,2) == 0x64E7170
    callers["0x44aed93"] = [0x44AE810,call.hex(),DEBIT]
    locations = {}
    for addr, suffix, line, col in [(0x648BA50, b"l1/src/qtys/impl_ntl.rs", 70, 1),
                                    (0x648BA38, b"l1/src/qtys/mod.rs", 847, 1),
                                    (0x648B9C0, b"l1/src/qtys/mod.rs", 834, 1),
                                    (0x647A958, b"hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
                                    (0x647A970, b"hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
                                    (0x647A940, b"hashbrown-0.15.2/src/raw/mod.rs", 88, 9),
                                    (0x647A850, b"indexmap/src/map/core.rs", 59, 35)]:
        n, l, k = struct.unpack("<QII", read(addr+8, 16))
        assert read(ptr[addr], n).endswith(suffix) and (l, k) == (line, col)
        locations[hex(addr)] = [suffix.decode(), l, k]
    symbols = {}

    def qualify(e, section, a, size, equal, spec):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, -4) for row in spec]
        placed = c.place(a, b, rel, fields, target)
        check_code(a, target, fields)
        for r, field in zip(rel, fields, strict=True):
            assert symbols.setdefault(r["symbol"], field[3]) == field[3]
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

    raw = b""
    records = []
    support = []
    gaps = {}
    with directory.open("rb") as stream:
        e = ELFFile(stream)
        for a, name, equal, size in [(SIGNED,"credit",926,964),(UNSIGNED,"unsigned",965,1018),
                                     (DEBIT,"debit",969,1020)]:
            edges = COMMON + (CONVERSION if a != SIGNED else [])
            if a == DEBIT:
                edges[8] = (2, ".data.rel.ro.", 0x648BA50)
            spec = [(o,*r) for o,r in zip(OFFSETS[a],edges,strict=True)]
            b, row = qualify(e, ".text."+name, a, size, equal, spec)
            assert row["masked_matches"] == [a]
            row["source_offset"] = len(raw)
            raw += b
            records.append(row)
        refs = [r["symbol"] for r in records[1]["relocations"]]
        assert refs[:10] == [r["symbol"] for r in records[0]["relocations"]]
        debit_refs = [r["symbol"] for r in records[2]["relocations"]]
        assert refs[:8]+refs[9:] == debit_refs[:8]+debit_refs[9:]
        assert read(0x7D3212,43) == e.get_section_by_name(refs[10]).data() == b"called `Result::unwrap()` on an `Err` value"
        assert read(0x648C598,24) == e.get_section_by_name(refs[11]).data()[:24] == struct.pack("<QQQ",0,0,1)
        assert ptr[0x648C5B0] == 0x43CCE10
        def helper(section, a, size, equal, fields):
            b, row = qualify(e, section, a, size, equal, fields)
            row["source_hex"] = b.hex()
            support.append(row)
            return row["relocations"]
        h = helper(refs[0], HASH, 363, 359, [(0x75,4,"5write",WRITE)])
        helper(h[0]["symbol"], WRITE, 471, 471, [])
        helper(refs[1], FIND, 316, 284, PROBE)
        for i in (2,4,5):
            a = COMMON[i][2]
            buf = e.get_section_by_name(refs[i]).data()
            dest = read(a, fdes[a]["end"]-a)
            assert len(buf) != len(dest)
            gaps[hex(a)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
            print(hex(a), len(buf), "vs", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=records, support=support, gaps=gaps,
                   callers=callers, relative=SLOTS, locations=locations, memcmp_slot=0x64DFB50)
    for file, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
