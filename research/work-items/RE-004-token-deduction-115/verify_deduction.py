"""Node #115, RE-004. Resolve all operand placements and check both layouts."""
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-aggregate-update-115"))
from check import c, extract

COMPACT, EXTENDED = 0x54E1300, 0x54E1680
FAMILY = 0x4200D90
SPECIAL = 0x7C87EF
FIELDS = [
    (0x20, 4, "6within", FAMILY, -4),
    (0x35, 4, "6within", FAMILY, -4),
    (0x4A, 4, "6within", FAMILY, -4),
    (0x77, 4, "3get17h", 0x4EF4480, -4),
    (0x7E, 9, "8FALLBACK", 0x64E71A8, -4),
    (0xB1, 2, ".data.rel.ro.", 0x64AA698, -4),
    (0xB8, 2, ".data.rel.ro.", 0x64AA6C0, -4),
    (0xC9, 9, "4Once4call", 0x64DF9F0, -4),
    (0xE7, 4, "6within", FAMILY, -4),
    (0xFC, 4, "6within", FAMILY, -4),
    (0x111, 4, "6within", FAMILY, -4),
    (0x164, 4, "4hash17h", 0x4717440, -4),
    (0x190, 4, "4find17h", 0x3EE6740, -4),
    (0x239, 4, "4hash17h", 0x4717440, -4),
    (0x266, 4, "4find17h", 0x3EE69C0, -4),
    (0x2A9, 2, "7SPECIAL", SPECIAL, -4),
    (0x2BB, 2, "7SPECIAL", SPECIAL, 12),
    (0x2D8, 4, "6within", FAMILY, -4),
    (0x369, 2, ".data.rel.ro.", 0x64768D8, -4),
    (0x36F, 9, "unwrap_failed", 0x64DF830, -4),
]
SITES = {
    COMPACT: {0x54E1A00: [0x54E1DAB], 0x54E9610: [0x54E9D1B, 0x54E9E04, 0x54EB94C]},
    EXTENDED: {0x54E21B0: [0x54E254C], 0x54E6510: [0x54E6C1B, 0x54E6D04, 0x54E884C]},
}


def operands(md, va, dest, fields=FIELDS):
    seen = {}
    pos = va
    for i in md.disasm(dest, va):
        pos += i.size
        if i.mnemonic == "call" and i.bytes[0] == 0xe8:
            assert i.imm_size == 4 and i.imm_offset == 1
            seen[i.address-va+1] = (4, i.operands[0].imm)
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in i.operands):
            assert i.mnemonic in ("mov", "movd", "movdqu", "lea", "call")
            # Capstone 5.0.7 reports size 2 for 66 0f 6e /r. Decode the
            # mod=00, r/m=101 field and the complete trailing disp32.
            assert i.modrm & 0xc7 == 5 and i.disp_offset+4 == i.size
            assert struct.unpack_from("<i", i.bytes, i.disp_offset)[0] == i.disp
            kind = 9 if i.mnemonic == "call" or i.address-va == 0x7b else 2
            seen[pos-va-4] = (kind, pos+i.disp)
        else:
            assert i.mnemonic != "call"
    assert pos == va+len(dest)
    assert seen == {off: (k, base+4+add) for off, k, _, base, add in fields}


def objects(folder):
    funcs, data, sizes = {}, {}, {}
    for path in sorted(folder.glob("*.o")):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.get_section_by_name(".symtab").iter_symbols():
                if not isinstance(s["st_shndx"], int) or not s["st_size"]:
                    continue
                name = s.name
                sec = e.get_section(s["st_shndx"])
                if s["st_info"]["type"] == "STT_FUNC":
                    sizes[name] = s["st_size"]
                    if "7compact17h" in name or "8extended17h" in name:
                        va = COMPACT if "7compact17h" in name else EXTENDED
                        assert va not in funcs
                        funcs[va] = (name, *extract(e, sec.name))
                elif s["st_info"]["type"] == "STT_OBJECT":
                    start = s["st_value"]
                    data[name] = sec.data()[start:start+s["st_size"]]
            for sec in e.iter_sections():
                if sec.name.startswith(".data.rel.ro."):
                    data[sec.name] = sec.data()
    assert set(funcs) == set(SITES)
    return funcs, data, sizes


def support(folder, md, fdes, read, ptr, image):
    """The shared read and write paths in the single-unit build."""
    row, get, find = 0x4E37170, 0x4EF4480, 0x4EFF000
    hashed, writer = 0x4EF4560, 0x4ECEAD0
    fields = {
        hashed: [(0x75, 4, "5write17h", writer, -4)],
        writer: [],
        row: [(0x1B, 4, "4hash17h", 0x4EF4560, -4),
              (0x53, 4, "4find17h", find, -4),
              (0x96, 4, "9defaulted", 0x582C250, -4)],
        get: [(0x6D, 4, "4hash17h", 0x4EF4560, -4),
              (0x91, 4, "4find17h", find, -4),
              (0xC5, 2, ".data.rel.ro.", 0x649E918, -4),
              (0xD1, 9, "panic_bounds_check", 0x64DF620, -4)],
        find: [(0xF2, 2, ".data.rel.ro.", 0x649EB20, -4),
               (0xF8, 9, "panic_const_add_overflow", 0x64DF520, -4),
               (0x115, 2, ".data.rel.ro.", 0x649EB38, -4),
               (0x11B, 9, "panic_const_add_overflow", 0x64DF520, -4),
               (0x122, 2, ".data.rel.ro.", 0x649E948, -4),
               (0x12B, 9, "panic_bounds_check", 0x64DF620, -4),
               (0x132, 2, ".data.rel.ro.", 0x649EB08, -4),
               (0x138, 9, "panic_const_add_overflow", 0x64DF520, -4)],
    }
    path, = folder.glob("*.o")
    results = []
    assert ptr[0x64DF620] == 0x1680CBF and ptr[0x64DF520] == 0x1681DA0
    with path.open("rb") as stream:
        e = ELFFile(stream)
        sections = [s.name for s in e.iter_sections() if s.name.startswith(".text.")]
        flag, = [s for s in sections if "8flag_row" in s]
        lookup, = [s for s in sections if "3get17h" in s and "IndexMap" in s]
        row_calls = extract(e, flag)[1]
        h = row_calls[0]["symbol"]
        w = extract(e, h)[1][0]["symbol"]
        for va, section, equal in [(row, flag, 155), (get, lookup, 202),
                                   (find, row_calls[1]["symbol"], 284),
                                   (hashed, h, 359), (writer, w, 471)]:
            b, rel, frame, cie = extract(e, section)
            n = len(b)
            f = fdes[va]
            assert n == f["end"]-va and f["lsda"] is None
            target = read(va, n)
            stats = c.compare(b, target, rel)
            assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
            placed = c.place(va, b, rel, fields[va], target)
            operands(md, va, target, fields[va])
            linked = c.frame(image, f["fde"])
            assert frame[12:] == linked[12:] and cie == c.frame(image, f["cie"])
            assert c.word(frame, 12) == n and f["fde"]+8+c.word(linked, 8) == va
            twins = [v for v, rec in fdes.items() if rec["end"]-v == n and
                     c.compare(b, read(v, n), rel)["relocation_qualified"]]
            assert va in twins
            for i in range(n):
                damaged = bytearray(target)
                damaged[i] ^= 1
                try:
                    c.place(va, b, rel, fields[va], damaged)
                except AssertionError:
                    continue
                raise ValueError(f"accepted mutation {va:#x} {i}")
            print("support", hex(va), equal, "/", n, "raw,", len(rel), "placed, CFI matches,",
                  len(twins), "masked matches,", n, "mutations rejected")
            results.append(dict(start=va, symbol=section, source_hex=b.hex(), target_hex=target.hex(),
                                placed_sha256=placed, relocations=rel, placements=fields[va], fde=f,
                                source_frame=frame.hex(), target_frame=linked.hex(), cie=cie.hex(),
                                comparison=stats, masked_matches=twins))
        assert results[0]["relocations"][0]["symbol"] == results[1]["relocations"][0]["symbol"]
        assert results[0]["relocations"][1]["symbol"] == results[1]["relocations"][1]["symbol"]
    # In the 16-unit profile the Entry default stays out of line.
    va = 0x582C250
    fields = [(0x52, 4, "13insert_unique", 0x4EF54C0, -4),
              (0x9A, 2, ".data.rel.ro.", 0x64B0F90, -4),
              (0xA0, 9, "panic_bounds_check", 0x64DF620, -4)]
    defaults = []
    for path in folder.parent.glob("*.o"):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if s.name.startswith(".text.") and "10or_default17h" in s.name:
                    defaults.append((s.name, *extract(e, s.name)))
    (section, b, rel, frame, cie), = defaults
    f = fdes[va]
    assert f["end"]-va == len(b) == 164 and f["lsda"] is None
    target = read(va, len(b))
    placed = c.place(va, b, rel, fields, target)
    operands(md, va, target, fields)
    stats = c.compare(b, target, rel)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 154
    linked = c.frame(image, f["fde"])
    assert frame[12:] == linked[12:]+bytes(4) and cie == c.frame(image, f["cie"])
    assert f["fde"]+8+c.word(linked, 8) == va
    twins = [v for v, rec in fdes.items() if rec["end"]-v == len(b) and
             c.compare(b, read(v, len(b)), rel)["relocation_qualified"]]
    assert twins == [va]
    for i in range(len(b)):
        damaged = bytearray(target)
        damaged[i] ^= 1
        try:
            c.place(va, b, rel, fields, damaged)
        except AssertionError:
            continue
        raise ValueError(f"accepted mutation {va:#x} {i}")
    print("support 0x582c250 154 / 164 raw, 3 placed, four source CFI nops, 164 mutations rejected")
    results.append(dict(start=va, symbol=section, source_hex=b.hex(), target_hex=target.hex(),
                        placed_sha256=placed, relocations=rel, placements=fields, fde=f,
                        source_frame=frame.hex(), target_frame=linked.hex(), cie=cie.hex(),
                        comparison=stats, masked_matches=twins, extra_source_cfa_nops=4))
    return results


def main(folder, write):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sections = {s["name"]: s for s in c.sections(image)}

    def read(a, n):
        sec, = [s for s in sections.values() if s["address"] and
                s["address"] <= a and a+n <= s["address"]+s["size"]]
        p = a - sec["address"] + sec["offset"]
        return image[p:p+n]

    rela = sections[".rela.dyn"]
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    bindings = {0x64E7A10: 0x4482740, 0x64DF620: 0x1680CBF, 0x64DF520: 0x1681DA0,
                0x64E71A8: 0x64FD9B0, 0x64FD9B0: 0x3D1E770, 0x64DF9F0: 0x5C87D50,
                0x64DF830: 0x1680C10, 0x64AA6B0: 0x561FC40, 0x64AA6B8: 0x5613900,
                0x64AA6C0: 0x44E31F, 0x64768D8: 0x432B6F}
    assert all(ptr[p] == dst for p, dst in bindings.items())
    assert read(0x64FD9B0+64, 4) == struct.pack("<I", 3)
    assert read(0x3D1E78C, 4) == bytes.fromhex("c6473e00")
    assert read(0x64AA698, 24) == struct.pack("<QQQ", 0, 8, 8) and 0x64AA698 not in ptr
    descriptors = {}
    for a, suffix, line, col in [(0x64768D8, b"l1/src/spot_meta.rs", 119, 33),
                                  (0x64AA6C0, b"library/std/src/sync/once.rs", 219, 20)]:
        n, l, k = struct.unpack("<QII", read(a+8, 16))
        path = read(ptr[a], n)
        assert path.endswith(suffix) and (l, k) == (line, col)
        descriptors[hex(a)] = [path.decode(), l, k]
    funcs, data, sizes = objects(folder)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    assert ptr[0x64E7A10] == 0x4482740
    assert read(0x450E80, 16) == struct.pack("<dd", 1e6, 1e6)
    records = []
    raw = b""
    for va in (COMPACT, EXTENDED):
        name, b, rel, frame, cie = funcs[va]
        f = fdes[va]
        assert f["end"]-va == len(b) == 883 and f["lsda"] is None
        dest = read(va, len(b))
        placed = c.place(va, b, rel, FIELDS, dest)
        operands(md, va, dest)
        symbols = [r["symbol"] for r in rel]
        assert symbols[12] != symbols[14]
        assert data[symbols[15]] == read(SPECIAL, 20) == bytes([0x22])*20
        assert data[symbols[4]][64:68] == read(0x64FD9B0+64, 4)
        assert data[symbols[5]][:24] == read(0x64AA698, 24)
        assert data[symbols[6]][8:24] == read(0x64AA6C0+8, 16)
        targets, helpers = {}, {}
        for sym, (_, kind, _, addr, _) in zip(symbols, FIELDS, strict=True):
            assert targets.setdefault(sym, addr) == addr
            if kind == 4:
                size = sizes[sym.removeprefix(".text.")]
                end = fdes[addr]["end"]
                helpers[hex(addr)] = dict(source_bytes=size, target_bytes=end-addr,
                                          target_sha256=c.sha(read(addr, end-addr)))
        stats = c.compare(b, dest, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 809
        linked = c.frame(image, f["fde"])
        padding = len(frame)-len(linked)
        print(hex(va), "extra source CFI nops", padding)
        assert padding in (0, 4)
        assert frame[12:] == linked[12:] + bytes(padding)
        assert cie == c.frame(image, f["cie"])
        assert c.word(frame, 12) == 883 and f["fde"] + 8 + c.word(linked, 8) == va
        assert f["fde"] + 4 - c.word(linked, 4) == f["cie"]
        twins = [v for v, row in fdes.items() if row["end"]-v == 883 and
                 c.compare(b, read(v, 883), rel)["relocation_qualified"]]
        assert twins == [va]
        callers = {}
        caller_use = {}
        for entry, sites in SITES[va].items():
            end = fdes[entry]["end"]
            ins = list(md.disasm(read(entry, end-entry), entry))
            assert ins[-1].address + ins[-1].size == end
            assert [i.address for i in ins if i.bytes[0] == 0xe8 and i.mnemonic == "call"
                    and i.operands[0].imm == va] == sites
            callers[hex(entry)] = {hex(pc): read(pc-11, 32).hex() for pc in sites}
            if entry in (0x54E1A00, 0x54E21B0):
                use = {i.address: i for i in ins}
                pc = sites[0]
                compact = va == COMPACT
                transfer, divide, spill, clear, update = (
                    (0x54E1E2E, 0x54E1EAE, 0x54E1F44, 0x54E2081, 0x54E5C20) if compact else
                    (0x54E25C6, 0x54E2648, 0x54E25DD, 0x54E27F1, 0x54E5AA0))
                for addr, expected in [
                    (pc+5, "mov qword ptr [rsp + 0x30], rax"),
                    (pc+10, "mov r13d, edx"),
                    (transfer-9, "mov r9, qword ptr [rsp + 0x30]"),
                    (transfer, "call"), (divide, "divpd"),
                    (spill, "mov byte ptr [rsp + 0xe], r13b"),
                    (clear-8, "cmp qword ptr [rsp + 0x30], 0"),
                    (clear, "mov byte ptr [rax + 0x3e], 0"),
                    (clear+0x25, "test byte ptr [rsp + 0xe], 1"),
                    (clear+0x34, "call 0x4e37170"),
                    (clear+0x39, "mov byte ptr [rax + 0x3e], 1"),
                    (clear+0x47, "neg rdx"),
                    (clear+0x52, f"call {update:#x}"),
                    (clear+0x64, "sub rdx, qword ptr [rsp + 0x30]"),
                    (clear+0x73, f"call {update:#x}")]:
                    i = use[addr]
                    text = i.mnemonic + " " + i.op_str
                    assert text == expected or (addr in (transfer, divide) and i.mnemonic == expected), text
                    caller_use[hex(addr)] = [i.bytes.hex(), text]
                for addr, slot in [(transfer, 0x64E7A10), (divide, 0x450E80)]:
                    i = use[addr]
                    assert addr+i.size+i.disp == slot
        for i in range(len(b) + len(FIELDS)):
            damaged = bytearray(dest)
            expected = FIELDS.copy()
            if i < len(b):
                damaged[i] ^= 1
            else:
                j = i-len(b)
                off, k, role, dst, add = expected[j]
                expected[j] = (off, k, role, dst+1, add)
            try:
                c.place(va, b, rel, expected, damaged)
            except AssertionError:
                continue
            raise ValueError(f"accepted mutation {va:#x} {i}")
        print(hex(va), "809 / 883 raw, 20 placed, CFI matches, unique, four direct calls,",
              "883 mutations and 20 shifts rejected")
        records.append(dict(symbol=name, start=va, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                            target_body_sha256=c.sha(dest), placed_sha256=placed, target_hex=dest.hex(),
                            source_offset=len(raw), extra_source_cfa_nops=padding, source_frame=frame.hex(), target_frame=linked.hex(),
                            cie=cie.hex(), relocations=rel, placements=FIELDS, comparison=stats,
                            masked_matches=twins, caller_windows=callers, caller_use=caller_use, helper_extents=helpers))
        raw += b
    assert records[0]["relocations"] == records[1]["relocations"]
    diff = [i for i in range(883) if raw[i] != raw[883+i]]
    assert diff == [0x6d, 0x6e, 0x12f, 0x130, 0x13f, 0x140]
    print("source differences", [hex(i) for i in diff])
    extra = support(folder / "single", md, fdes, read, ptr, image)
    result = dict(support=extra, target_sha256=c.DIGEST, records=records, relative_bindings=bindings,
                  locations=descriptors, source_differences=diff)
    for file, payload in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
