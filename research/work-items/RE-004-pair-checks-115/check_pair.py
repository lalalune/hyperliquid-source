"""RE-004 #3908. Verify node #115 two pair validation paths."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

LONG, SHORT, RESUME = 0x55CD8A0, 0x55CDD30, 0x63F0A50
SLOTS = {0x64DF4C0: 0x1680CAB}
CALLERS = [(0x55C1580, LONG, 0x55C1666, 0x55C16AB), (0x55C1110, SHORT, 0x55C11F6, 0x55C123B)]
SEARCH = [(i, 9, "memcmp", 0x64DFB50) for i in (0x44, 0xbd, 0x119, 0x190, 0x1bd)]
DROP = [(0x77, 4, "10dying_next", 0x51E1590)]


def spec(a):
    return [(0x68, 9, "memcmp", 0x64DFB50), (0x123, 4, "6search", 0x57F8390),
            (0x2a4, 4, "7collect", 0x5347DE0), (0x2b4, 4, "6remove", 0x51D87E0),
            (0x339, 4, "6follow", 0x55CFA30 if a == LONG else 0x55CF5D0),
            (0x417, 4, "10dying_next", 0x51E1590), (0x457, 4, "10dying_next", 0x51E1590),
            (0x474, 4, "drop_in_place", 0x5242320), (0x47c, 4, "_Unwind_Resume", RESUME),
            (0x482, 9, "panic_in_cleanup", 0x64DF4C0)]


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
    for start, dst, first, second in CALLERS:
        assert read(first-2, 2).hex() == "31c9" and read(second-5, 5).hex() == "b901000000"
        for pc in (first, second):
            call = read(pc, 5)
            assert start <= pc < pc+5 <= fdes[start]["end"]
            assert call[0] == 0xe8 and pc+5+c.word(call, 1) == dst
            callers[hex(pc)] = [start, call.hex(), dst]

    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
        ix, = [info>>32 for a, info, add in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
               if a == 0x64DFB50 and info & 0xffffffff == 6 and add == 0]
        assert e.get_section_by_name(".dynsym").get_symbol(ix).name == "memcmp"

    def qualify(e, section, a, size, equal, spec):
        b, rel, frame, cie = extract(e, section)
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, -4) for row in spec]
        placed = c.place(a, b, rel, fields, target)
        moves = {0x68: ("488b1d", 0xb1, "ffd3")} if a in (LONG, SHORT) else (
            {0xbd: ("488b2d", 0xee, "ffd5")} if a == 0x57F8390 else {})
        for pos, (opcode, call, reg) in moves.items():
            assert target[pos-3:pos].hex() == opcode
            assert a+pos+4+c.word(target, pos) == 0x64DFB50
            assert target[call:call+2].hex() == reg
        operands(a, target, [f for f in fields if f[0] not in moves])
        assert all(addr in fdes or addr == RESUME for _, kind, _, addr, _ in fields if kind == 4)
        stats = c.compare(b, target, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"]+4-c.word(linked, 4) == f["cie"]
        assert f["fde"]+8+c.word(linked, 8) == a
        assert c.word(frame, 12) == c.word(linked, 12) == size
        ls = e.get_section_by_name(".gcc_except_table." + section[6:])
        if a not in (LONG, SHORT):
            assert ls is None and f["lsda"] is None
            assert linked[12:] == frame[12:] and cie == common, (hex(a), frame.hex(), linked.hex())
            lsda = b""
        else:
            lsda = ls.data()
            assert frame[16] == linked[16] == 4
            assert frame[21:] == linked[21:], (frame.hex(), linked.hex())
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert len(lsda) == 40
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

    records, raw, gaps = [], b"", {}
    for layout, a in [("long", LONG), ("short", SHORT)]:
        obj, = (directory / layout).glob("pair.pair.*.rcgu.o")
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            name, = [s.name for s in e.iter_sections() if s.name.startswith(".text.") and "8validate17" in s.name]
            body, root = qualify(e, name, a, 1158, 1124, spec(a))
            assert root["masked_matches"] == ([a] if a == LONG else [0x2C57E90, a])
            if a == SHORT:
                twin = 0x2C57E90
                other = read(twin, 1158)
                assert twin + 0x33d + c.word(other, 0x339) == 0x2C59480
                try:
                    c.place(twin, body, root["relocations"], root["placements"], other)
                except AssertionError:
                    print("other masked candidate fails placement at", hex(twin))
                else:
                    raise ValueError("wrong caller family accepted")
            root["source_offset"] = len(raw)
            raw += body
            refs = [r["symbol"] for r in root["relocations"]]
            _, search = qualify(e, refs[1], 0x57F8390, 492, 477, SEARCH)
            _, drop = qualify(e, refs[7], 0x5242320, 139, 135, DROP)
            assert refs[5] == refs[6] == drop["relocations"][0]["symbol"]
            symbols = {}
            for record in (root, search, drop):
                for rel, field in zip(record["relocations"], record["placements"], strict=True):
                    assert symbols.setdefault(rel["symbol"], field[3]) == field[3]
            if records:
                assert support == [search, drop]
            support = [search, drop]
            records.append(root)
            for i in (2, 3, 4, 5):
                addr = spec(a)[i][3]
                buf = e.get_section_by_name(refs[i]).data()
                dest = read(addr, fdes[addr]["end"]-addr)
                assert len(buf) != len(dest)
                gaps[layout+":"+hex(addr)] = [len(buf), len(dest), c.sha(buf), c.sha(dest)]
                print(hex(addr), len(buf), "vs", len(dest), "unmatched")
    assert sum(x != y for x, y in zip(raw[:1158], raw[1158:])) == 14
    records = dict(target_sha256=c.DIGEST, records=records, support=support, gaps=gaps,
                   callers=callers, relative=SLOTS, memcmp_slot=0x64DFB50)
    for file, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
