"""RE-004 #3908. Verify node #115 account selector."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

ROOT = 0x4479A20
RESUME = 0x63F0A50
SLOTS = {0x64E79D0: ROOT, 0x64DF480: 0x6355830, 0x64DF498: 0x141E264,
         0x64DF4A0: 0x635DE30, 0x64DF830: 0x1680C10}
GATHER = [
    (0x3e, 9, "handle_error", 0x64DF498), (0x55, 9, "_rjem_malloc", 0x64DF480),
    (0xa4, 4, "4next17", 0x37C5980), (0xdc, 9, "handle_error", 0x64DF498),
    (0xf6, 9, "_rjem_sdallocx", 0x64DF4A0), (0xfe, 4, "_Unwind_Resume", RESUME)]
NEXT = [
    (0x1fb, 2, ".data.rel.ro.", 0x646EBD8), (0x201, 9, "unwrap_failed", 0x64DF830),
    (0x20a, 2, ".data.rel.ro.", 0x646AA60), (0x210, 9, "unwrap_failed", 0x64DF830)]
CALLERS = [(start, pc) for start, sites in [
    (0x2BF2ED0, (0x2BF342B, 0x2BF5994, 0x2BF6E11)),
    (0x54CFA90, (0x54D0041, 0x54D2AB4, 0x54D3C59)),
    (0x54D57B0, (0x54D5D6C, 0x54D875A, 0x54D991A))] for pc in sites]
SPEC = [
    (0x90, 4, "6gather", 0x3DBD970), (0xc0, 4, "8explicit", 0x457C920),
    (0x148, 4, "6gather", 0x3DBD970), (0x178, 4, "6active", 0x457C470),
    (0x1c9, 4, "3map", 0x3C6DF60), (0x251, 4, "7consume", 0x451E9B0)]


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
        assert call[:2] == b"\xff\x15" and pc+6+c.word(call, 2) == 0x64E79D0
        callers[hex(pc)] = [start, call.hex()]

    assert read(0x2bf3420,11) == bytes.fromhex("ba020000004531c04531c9")
    assert read(0x2bf598c,8) == bytes.fromhex("ba020000004531c9")
    assert read(0x2bf6e09,8) == bytes.fromhex("ba030000004531c9")

    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    for addr, line, col in [(0x646EBD8, 534, 47), (0x646AA60, 161, 36)]:
        assert read(ptr[addr], 95).endswith(b"library/alloc/src/collections/btree/navigate.rs")
        assert struct.unpack("<QII", read(addr+8, 16)) == (95, line, col)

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
        if a == ROOT:
            assert ls is None and f["lsda"] is None
            assert linked[12:] == frame[12:] and cie == common
            lsda = b""
        else:
            lsda = ls.data()
            assert frame[16] == linked[16] == 4
            # Four extra DW_CFA_nop bytes pad the final object FDE.
            padding = bytes(4) if a == 0x3DBD970 else b""
            assert frame[21:] == linked[21:] + padding
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert len(lsda) == (20 if a == 0x3DBD970 else 16)
            assert read(f["lsda"], len(lsda)) == lsda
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

    with directory.open("rb") as stream:
        e = ELFFile(stream)
        raw, root = qualify(e, ".text.choose_accounts", ROOT, 617, 596, SPEC)
        assert root["masked_matches"] == [ROOT]
        root["source_offset"] = 0
        refs = [r["symbol"] for r in root["relocations"]]
        assert refs[0] == refs[2] and len(set(refs)) == 5
        _, gather = qualify(e, refs[0], 0x3DBD970, 258, 234, GATHER)
        _, step = qualify(e, gather["relocations"][2]["symbol"], 0x37C5980, 534, 518, NEXT)
        symbols = {}
        for record in (root, gather, step):
            for rel, field in zip(record["relocations"], record["placements"], strict=True):
                assert symbols.setdefault(rel["symbol"], field[3]) == field[3]
        gaps = {}
        for i in (1, 3, 4, 5):
            addr = SPEC[i][3]
            buf = e.get_section_by_name(refs[i]).data()
            dest = read(addr, fdes[addr]["end"]-addr)
            assert len(buf) != len(dest)
            gaps[hex(addr)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
            print(hex(addr), len(buf), "vs", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[root], support=[gather, step], gaps=gaps,
                   callers=callers, relative=SLOTS)
    for file, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
