"""Static closure of the #115 existing-token balance loop and ring insertion."""
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-quote-enable-115"))
import census as c

VA, RING = 0x3BFBEF0, 0x4546250
CELL = 0x64F01C0
# Symbol/slot addresses, before including RELA addends. At two references
# the +20 addend gives the state word at CELL+24 relative to the next PC.
FIELDS = [
    (0x5B, 4, "10insert_mut", RING, -4),
    (0x92, 4, "5entry17h", 0x3CCCB60, -4),
    (0x9A, 4, "10or_default", 0x3F18CA0, -4),
    (0xA9, 4, "5entry17h", 0x3CD0DA0, -4),
    (0x119, 4, "12insert_entry", 0x370F210, -4),
    (0x17D, 2, "5GUARD", CELL, 20),
    (0x197, 2, "5GUARD", CELL, -4),
    (0x1AD, 2, "5GUARD", CELL, 20),
    (0x1BC, 2, ".data.rel.ro.", 0x63FE250, -4),
    (0x1C3, 2, ".data.rel.ro.", 0x63FE278, -4),
    (0x1C9, 9, "4Once4call", 0x64DF9F0, -4),
    (0x1EF, 2, "anon.", 0x7C624D, -4),
    (0x1F6, 2, "anon.", 0x647DC88, -4),
    (0x201, 9, "expect_failed", 0x64DF770, -4),
]
RING_FIELDS = [
    (0x2F, 9, "4grow", 0x64E5CF0, -4),
    (0x7A, 4, "9wrap_copy", 0x456D4A0, -4),
    (0xB9, 4, "9wrap_copy", 0x456D4A0, -4),
    (0xF9, 2, "anon.", 0x7D3DAD, -4),
    (0x100, 2, "anon.", 0x648F368, -4),
    (0x10B, 9, "panic_fmt", 0x64DF6B8, -4),
]


def objects(directory):
    functions, data = {}, {}
    for path in sorted(directory.glob("genesis.*.rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")

            def name(r):
                sym = tab.get_symbol(r["r_info_sym"])
                return sym.name or elf.get_section(sym["st_shndx"]).name

            eh = elf.get_section_by_name(".eh_frame")
            for sec in elf.iter_sections():
                if sec.name.startswith((".data.", ".rodata.")):
                    data[sec.name] = sec.data()
            for sym in tab.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or not sym["st_size"]:
                    continue
                sec = elf.get_section(idx)
                if sym["st_info"]["type"] == "STT_OBJECT":
                    start = sym["st_value"]
                    data[sym.name] = sec.data()[start:start + sym["st_size"]]
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if not any(k in sym.name for k in ("write_existing", "insert_mut", "V$GT$5entry17h",
                                                   "10or_default", "12insert_entry")):
                    continue
                assert sym["st_value"] == 0 and sec.data_size == sym["st_size"]
                rel = elf.get_section_by_name(".rela" + sec.name)
                if rel is None:
                    continue
                assert rel["sh_info"] == idx
                rows = [dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                             width=4, symbol=name(r)) for r in rel.iter_relocations()]
                pc, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if tab.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                pos = pc["r_offset"] - 8
                frame = c.frame(eh.data(), pos)
                cie = c.frame(eh.data(), pos + 4 - c.word(frame, 4))
                assert sym.name not in functions
                functions[sym.name] = (sec.data(), rows, frame, cie)
    return functions, data


def check_operands(va, body, fields):
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    decoded = list(engine.disasm(body, va))
    assert sum(i.size for i in decoded) == len(body)
    by_end = {i.address + i.size - va: i for i in decoded}
    for off, kind, _, base, add in fields:
        assert off + 4 in by_end, "field end"
        i = by_end[off+4]
        if kind == 4:
            assert i.mnemonic == "call" and i.bytes[0] == 0xE8 and i.imm_size == 4
            address = i.operands[0].imm
        else:
            assert i.mnemonic in (("mov", "lea") if kind == 2 else ("call",))
            assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP and i.disp_size == 4
            address = i.address + i.size + i.disp
        assert address == base + add + 4
    assert sum(i.mnemonic == "call" for i in decoded) == sum(k in (4, 9) for _, k, *_ in fields)


def main(directory, write):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 node #115", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sections = {s["name"]: s for s in c.sections(image)}

    def read(a, n):
        sec, = [s for s in sections.values() if s["address"] and
                s["address"] <= a and a+n <= s["address"]+s["size"]]
        p = a - sec["address"] + sec["offset"]
        return image[p:p+n]

    rela = sections[".rela.dyn"]
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    bindings = {0x64E7D40: VA, 0x64DF9F0: 0x5C87D50, 0x64DF770: 0x1680BD0,
                CELL: 0x1568DE0, 0x63FE268: 0x1568980, 0x63FE270: 0x155FD80,
                0x64E5CF0: 0x45615F0, 0x64DF6B8: 0x1680E80}
    assert all(ptr[k] == dst and dst in fdes for k, dst in bindings.items())
    assert read(CELL, 32) == bytes(24) + struct.pack("<Q", 3)
    assert read(0x63FE250, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0)
    descriptors = {}
    for a, path, line, col in [(0x647DC88, b"base/src/l1_map/entry.rs", 64, 17),
                               (0x63FE278, b"library/std/src/sync/once.rs", 219, 20),
                               (0x648F368, b"library/alloc/src/collections/vec_deque/mod.rs", 2431, 9)]:
        n, l, k = struct.unpack("<QII", read(a+8, 16))
        filename = read(ptr[a], n)
        assert filename.endswith(path) and (l, k) == (line, col)
        descriptors[hex(a)] = [hex(ptr[a]), filename.decode(), l, k]
    callers = {}
    for a in (0x55C8FE0, 0x55C9DD0, 0x2C55A20):
        assert fdes[a]["end"] == a + 3558
        pc = a + 0x83D
        call = read(pc, 6)
        assert call[:2] == b"\xff\x15" and pc + 6 + c.word(call, 2) == 0x64E7D40
        callers[hex(pc)] = read(pc-20, 26).hex()

    functions, data = objects(directory)
    root, = [s for s in functions if "write_existing" in s]
    raw, rows, _, _ = functions[root]
    assert rows[5]["symbol"] == rows[6]["symbol"] == rows[7]["symbol"]
    for i, size in ((5, 32), (8, 40), (9, 24), (11, 20)):
        assert data[rows[i]["symbol"]] == read(FIELDS[i][3], size)
    assert read(0x7C624D, 20) == b"Out of bounds access"
    ring = rows[0]["symbol"]
    assert data[functions[ring][1][3]["symbol"]] == read(0x7D3DAD, 19) == b"index out of bounds"

    def qualify(a, symbol, fields, size, equal):
        b, rel, frame, cie = functions[symbol]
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
        print(hex(a), symbol, equal, "/", size, "raw,", len(rel), "placed, CFI matches")
        return dict(symbol=symbol, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                    target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                    source_frame=frame.hex(), target_frame=linked.hex(), cie=cie.hex(),
                    relocations=rel, placements=fields, comparison=stats)

    record = qualify(VA, root, FIELDS, 517, 465)
    record["source_offset"] = 0
    record["callers"] = callers
    twins = [a for a, f in fdes.items() if f["end"]-a == 517 and
             c.compare(raw, read(a, 517), rows)["relocation_qualified"]]
    assert twins == [VA]
    record["masked_matches"] = twins
    for i in range(518):
        damaged = bytearray(read(VA, 517))
        expected = FIELDS.copy()
        if i < 517:
            damaged[i] ^= 1
        else:
            off, k, role, dst, add = expected[5]
            expected[5] = (off, k, role, dst+1, add)
        try:
            c.place(VA, raw, rows, expected, damaged)
        except AssertionError:
            continue
        raise ValueError(f"accepted corruption {i}")
    print("3 callers, unique masked FDE, 517 mutations and shifted Once state rejected")
    support = [qualify(RING, ring, RING_FIELDS, 271, 249)]
    support[0]["source_hex"] = functions[ring][0].hex()
    for i in (1, 2, 3, 4):
        a, name = FIELDS[i][3], rows[i]["symbol"]
        b, rel, frame, _ = functions[name]
        dest = read(a, fdes[a]["end"]-a)
        result = dict(symbol=name, fde=fdes[a], source_hex=b.hex(), target_hex=dest.hex(),
                      source_frame=frame.hex(), relocations=rel, extent_mismatch=len(b) != len(dest))
        if len(b) == len(dest):
            stats = c.compare(b, dest, rel)
            assert not stats["relocation_qualified"]
            result["comparison"] = stats
        support.append(result)
        print(hex(a), len(b), "/", len(dest), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[record], support=support,
                   relative_bindings=bindings, locations=descriptors)
    for file, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
