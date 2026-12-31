"""RE-004. Verify withdrawal position selection over both position containers."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-aggregate-update-115")
from check import ELFFile, c, extract

RATIO, CELL, RESUME = 0x4478670, 0x64FDA80, 0x63F0A50
SLOTS = {0x64E7BD0: RATIO, 0x64EA780: 0x43BBF00, 0x64DF9F0: 0x5C87D50,
         0x64DF4A0: 0x635DE30, CELL: 0x44E9F40, 0x648C4B0: 0x44DD1B0, 0x648C4B8: 0x44DB370}
CALLERS = [(0x2C3F5E0, 0x2C40D6F)]
SPEC = [
    (0x23, 2, ".LCPI", 0x4592B0), (0x58, 4, "6lookup", 0x4716BE0),
    (0x5e, 2, "7DEFAULT", CELL), (0x70, 2, "7DEFAULT", CELL),
    (0x1d6, 4, "9tree_next", 0x37C5BA0), (0x207, 2, ".LCPI", 0x459808),
    (0x215, 2, ".LCPI", 0x459360), (0x223, 2, ".LCPI", 0x458E50),
    (0x27c, 9, "8grow_one", 0x64EA780), (0x294, 2, ".LCPI", 0x459808),
    (0x2a0, 2, ".LCPI", 0x459360), (0x2ac, 2, ".LCPI", 0x458E50),
    (0x2f2, 2, "7DEFAULT", CELL), (0x308, 2, "7DEFAULT", CELL),
    (0x30f, 2, ".data.rel.ro.", 0x648C498), (0x316, 2, ".data.rel.ro.", 0x648C4C0),
    (0x329, 9, "Once4call", 0x64DF9F0), (0x354, 9, "sdallocx", 0x64DF4A0),
    (0x35c, 4, "_Unwind_Resume", RESUME)]


def operands(a, target, fields):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(target, a))
    assert sum(i.size for i in code) == len(target)
    by_end = {i.address + i.size: i for i in code}
    for off, kind, _, base, add in fields:
        addr = base + add + 4
        i = by_end[a+off+4]
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == addr
        else:
            # Capstone 5 reports disp_size=2 on 66 0f 2e. Require the
            # decoded offset and the full trailing signed disp32 instead.
            assert i.disp_offset == i.size - 4
            assert c.word(i.bytes, i.disp_offset) == i.disp == addr - i.address - i.size
            assert any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                       for o in i.operands)
            if kind == 9:
                assert i.mnemonic == "call"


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
        assert call[:2] == b"\xff\x15" and pc+6+c.word(call, 2) == 0x64E7BD0
        callers[hex(pc)] = [start, call.hex()]
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    assert read(0x2C40D0F, 4).hex() == '4983fd01'
    assert read(0x2C40D66, 9).hex() == 'f20f10842450040000'
    assert read(0x648C498, 24) == struct.pack("<QQQ", 0, 8, 8)
    assert read(ptr[0x648C4C0], 76).endswith(b"library/std/src/sync/once.rs")
    assert struct.unpack("<QII", read(0x648C4C8, 16)) == (76, 219, 20)

    def qualify(e, section, a, size, equal, spec):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, 116 if row[0] in (0x5e, 0x308) else -4) for row in spec]
        placed = c.place(a, b, rel, fields, target)
        operands(a, target, fields)
        assert all(addr in fdes or addr == RESUME for _, kind, _, addr, _ in fields if kind == 4)
        stats = c.compare(b, target, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"]+4-c.word(linked, 4) == f["cie"]
        assert f["fde"]+8+c.word(linked, 8) == a
        assert c.word(frame, 12) == c.word(linked, 12) == size
        ls = e.get_section_by_name(".gcc_except_table." + section[6:])
        lsda = ls.data()
        assert frame[16] == linked[16] == 4
        assert frame[21:] == linked[21:]
        assert cie[:19] == common[:19] and cie[23:] == common[23:]
        assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
        assert len(lsda) == 28 and read(f["lsda"], len(lsda)) == lsda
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
    for obj in directory.glob("ratio.ratio.*.rcgu.o"):
        with obj.open("rb") as stream:
            if ELFFile(stream).get_section_by_name(".text.ratio"):
                matches.append(obj)
    obj, = matches
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        raw, root = qualify(e, ".text.ratio", RATIO, 864, 790, SPEC)
        assert root["masked_matches"] == [RATIO]
        root["source_offset"] = 0
        refs = [r["symbol"] for r in root["relocations"]]
        assert len({refs[i] for i in (2,3,12,13)}) == 1
        cell = e.get_section_by_name(refs[2]).data()
        assert len(cell) == 128 and cell[8:] == read(CELL+8, 120)
        data = {}
        for i in (0, 5, 6, 7, 9, 10, 11):
            dst = SPEC[i][3]
            sym, = e.get_section_by_name(".symtab").get_symbol_by_name(refs[i])
            pos = sym["st_value"]
            buf = e.get_section(sym["st_shndx"]).data()[pos:pos+8]
            assert buf == read(dst, 8)
            data[hex(dst)] = buf.hex()
        for i in (14, 15):
            dst = SPEC[i][3]
            buf = e.get_section_by_name(refs[i]).data()
            assert buf[8:24] == read(dst+8, 16)
            data[hex(dst)] = read(dst,len(buf)).hex()
        assert read(0x4592B0, 8) == struct.pack("<d", 1.0)
        assert read(0x459808, 8) == struct.pack("<d", -(2.0**63))
        assert read(0x459360, 8) == struct.pack("<d", 2.0**63)
        assert read(0x458E50, 8) == struct.pack("<d", 2.0**63 - 1024)
        gaps = {}
        for i in (1, 4):
            addr = SPEC[i][3]
            buf = e.get_section_by_name(refs[i]).data()
            dest = read(addr, fdes[addr]["end"]-addr)
            assert len(buf) != len(dest)
            gaps[hex(addr)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
            print(hex(addr), len(buf), "vs", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[root], gaps=gaps,
                   callers=callers, relative=SLOTS, data=data)
    for file, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
