"""RE-004. Verify the full aggregate price gate and the list cleanup."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-aggregate-update-115")
from check import ELFFile, c, extract

GATE, DROP = 0x447AB80, 0x44E4950
FREE, RESUME = 0x64DF4A0, 0x63F0A50
SLOTS = {0x64E79C0: GATE, 0x64EAAC0: 0x44810D0, 0x64E5A68: 0x44E5C20,
         0x64DF6E8: 0x141E3A0, 0x64E0C10: 0x5C8B150, 0x64DF6A0: 0x1680C30,
         FREE: 0x635DE30}
CALLERS = [(0x2BF1E90, 0x2BF2566), (0x2BF2ED0, 0x2BF3165), (0x54CD990, 0x54CE093),
           (0x54CE5A0, 0x54CECA3), (0x54CFA90, 0x54CFD61), (0x54D57B0, 0x54D5A8A)]
SPEC = [
    (0x25, 4, "6filter", 0x366CE20), (0x54, 4, "5marks", 0x3DC86B0),
    (0x63, 4, "6prices", 0x3CC57C0), (0x71, 9, "total", 0x64EAAC0),
    (0x88, 2, ".LCPI", 0x4593E0), (0xb9, 2, ".LCPI", 0x459808),
    (0xc7, 2, ".LCPI", 0x459360), (0xdb, 2, ".LCPI", 0x459360),
    (0xf5, 2, ".LCPI", 0x458E50), (0x114, 2, ".LCPI", 0x4599A0),
    (0x141, 9, "Display3fmt", 0x64E5A68), (0x15c, 2, ".Lanon.", 0x44CAF1),
    (0x16c, 9, "format_inner", 0x64DF6E8), (0x18f, 9, "StringE8grow_one", 0x64E0C10),
    (0x1bb, 4, "5clear", 0x366CC80), (0x210, 2, ".rodata.", 0x7D3212),
    (0x217, 2, ".data.rel.ro.", 0x648C598), (0x21e, 2, ".data.rel.ro.", 0x648BA38),
    (0x22e, 9, "unwrap_failed", 0x64DF6A0), (0x246, 9, "sdallocx", FREE),
    (0x24e, 4, "drop_in_place", DROP), (0x256, 4, "_Unwind_Resume", RESUME),
    (0x261, 4, "drop_in_place", DROP), (0x269, 4, "_Unwind_Resume", RESUME)]
RELEASE = [(i, 9, "sdallocx", FREE) for i in (0x20, 0x39, 0x52, 0x6a, 0xaf)]


def operands(a, target, fields):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(target, a))
    assert sum(i.size for i in code) == len(target)
    by_end = {i.address + i.size: i for i in code}
    for off, kind, _, addr, _ in fields:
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
                if addr == 0x64E5A68 or (a == DROP and off == 0x6a):
                    assert i.mnemonic == "mov"
                elif a == DROP and off == 0xaf:
                    assert i.mnemonic == "jmp"
                else:
                    assert i.mnemonic == "call"
    if a == DROP:
        assert [(i.address, i.mnemonic) for i in code
                if "r13" in i.op_str and i.mnemonic not in ("push", "pop")] == [
                    (0x44E49B7, "mov"), (0x44E49D9, "call")]
        assert by_end[0x44E49BE].op_str.startswith("r13,") and by_end[0x44E49DC].op_str == "r13"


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
        assert call[:2] == b"\xff\x15" and pc+6+c.word(call, 2) == 0x64E79C0
        callers[hex(pc)] = [start, call.hex()]
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    assert read(ptr[0x648BA38], 18) == b"l1/src/qtys/mod.rs"
    assert struct.unpack("<QII", read(0x648BA40, 16)) == (18, 847, 1)
    assert ptr[0x648C5B0] == 0x43CCE10
    assert read(0x648C598, 24) == struct.pack("<QQQ", 0, 0, 1)

    def qualify(e, section, a, size, equal, spec):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, -4) for row in spec]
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
        if a == GATE:
            lsda = ls.data()
            assert frame[16] == linked[16] == 4
            assert frame[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert len(lsda) == 28 and read(f["lsda"], len(lsda)) == lsda
        else:
            lsda = b""
            assert ls is None and f["lsda"] is None and linked[12:] == frame[12:] and cie == common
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
    for obj in sorted(directory.glob("gate.gate.*.rcgu.o")):
        with obj.open("rb") as stream:
            if ELFFile(stream).get_section_by_name(".text.gate"):
                matches.append(obj)
    obj, = matches
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        raw, root = qualify(e, ".text.gate", GATE, 621, 527, SPEC)
        assert root["masked_matches"] == [GATE]
        root["source_offset"] = 0
        refs = [r["symbol"] for r in root["relocations"]]
        assert refs[20] == refs[22]
        b, drop = qualify(e, refs[20], DROP, 189, 169, RELEASE)
        drop["source_hex"] = b.hex()
        data = {}
        for i, width in [(j, 8) for j in range(4, 10)] + [(11, 111), (15, 43), (16, 24)]:
            dst = SPEC[i][3]
            if refs[i].startswith((".LCPI", ".Lanon.")):
                sym, = e.get_section_by_name(".symtab").get_symbol_by_name(refs[i])
                pos = sym["st_value"]
                buf = e.get_section(sym["st_shndx"]).data()[pos:pos+width]
            else:
                buf = e.get_section_by_name(refs[i]).data()[:width]
            assert buf == read(dst, width)
            data[hex(dst)] = buf.hex()
        assert read(0x459360, 8) == struct.pack("<d", 2.0**63)
        assert read(0x458E50, 8) == struct.pack("<d", 2.0**63 - 1024)
        gaps = {}
        for i in (0, 1, 2, 14):
            addr = SPEC[i][3]
            buf = e.get_section_by_name(refs[i]).data()
            dest = read(addr, fdes[addr]["end"]-addr)
            assert len(buf) != len(dest)
            gaps[hex(addr)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
            print(hex(addr), len(buf), "vs", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[root], support=[drop], gaps=gaps,
                   callers=callers, relative=SLOTS, data=data)
    for file, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
