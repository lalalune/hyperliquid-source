"""Node #115 event callback. Read object code and ELF only."""
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-quote-enable-115"))
import census as c

VA = 0x51FC3E0
SIZE = 494
FIELDS = [
    (0x36, 9, "memcpy", 0x64DF508),
    (0x41, 4, "7forward", 0x5B57860),
    (0x51, 9, "Utc3now", 0x64E0990),
    (0x79, 2, ".LCPI", 0x4593E0),
    (0x7f, 9, "duration_from_seconds", 0x64E0F70),
    (0xdc, 9, "overflowing_add_signed", 0x64E0F78),
    (0x148, 9, "8add_days", 0x64E0AA0),
    (0x17f, 2, "anon.", 0x4679D0),
    (0x1bc, 4, "4send", 0x4E39E40),
    (0x1c4, 4, "Event$u20$as$u20$core..ops..drop", 0x51C4EE0),
    (0x1dc, 4, "Event$u20$as$u20$core..ops..drop", 0x51C4EE0),
    (0x1e4, 4, "_Unwind_Resume", 0x63F0A50),
    (0x1ea, 9, "panic_in_cleanup", 0x64DF4C0),
]
RELATIVE = {0x64EBC40: VA, 0x64E0990: 0x1629690, 0x64E0F70: 0x15ED960,
            0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0, 0x64DF4C0: 0x1680CAB}


FORWARD = 0x5B57860
HANDOFF = [
    (0x2d, 9, "Utc3now", 0x64E0990),
    (0x5a, 4, "4send", 0x4E39E40),
    (0xaa, 4, "6insert", 0x57C49F0),
    (0xe4, 4, "7resolve", 0x5ADFC70),
    (0x114, 4, "6insert", 0x57C5120),
    (0x145, 9, "memcpy", 0x64DF508),
    (0x150, 4, "5store", 0x5828A30),
    (0x171, 4, "5cache", 0x43CCD70),
    (0x184, 4, "drop_in_place", 0x5B222F0),
    (0x18c, 4, "_Unwind_Resume", 0x63F0A50),
    (0x192, 9, "panic_in_cleanup", 0x64DF4C0),
]


def object_record(directory, size):
    bodies, constants = [], {}
    for file in sorted(directory.glob("route.*rcgu.o")):
        if not file.name.startswith(("route.route.", "route.node115_base-")):
            continue
        with file.open("rb") as stream:
            e = ELFFile(stream)
            tab = e.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int):
                    continue
                if sym.name.startswith((".LCPI", "anon.")) and sym["st_size"] in (0, 12):
                    start = sym["st_value"]
                    width = sym["st_size"] or 8
                    constants[file.name, sym.name] = e.get_section(idx).data()[start:start + width]
            for sym in tab.get_symbol_by_name("route") or []:
                idx = sym["st_shndx"]
                if not isinstance(idx, int):
                    continue
                sec = e.get_section(idx)
                assert sec.name == ".text.route" and sym["st_info"]["type"] == "STT_FUNC"
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size == size
                def name(r):
                    s = tab.get_symbol(r["r_info_sym"])
                    return s.name or e.get_section(s["st_shndx"]).name
                rel = e.get_section_by_name(".rela.text.route")
                assert rel["sh_info"] == idx
                rows = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                             symbol=name(r), addend=r["r_addend"]) for r in rel.iter_relocations()]
                eh = e.get_section_by_name(".eh_frame").data()
                deps = {name(r): r["r_offset"] for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                        if r["r_info_type"] == 2 and r["r_addend"] == 0}
                at = deps[".text.route"] - 8
                cie = at + 4 - c.word(eh, at+4)
                assert deps[".gcc_except_table.route"] == at + 17
                assert deps["DW.ref.rust_eh_personality"] == cie + 19
                lsda = e.get_section_by_name(".gcc_except_table.route")
                assert not e.get_section_by_name(".rela.gcc_except_table.route")
                bodies.append((file.name, sec.data(), rows, c.frame(eh, at), c.frame(eh, cie), lsda.data()))
    file, raw, rows, frame, cie, lsda = bodies[0]
    assert len(bodies) == 1
    if size == 406:
        assert rows[2]["symbol"] != rows[4]["symbol"]
        return raw, rows, frame, cie, lsda, None, None
    assert rows[9]["symbol"] == rows[10]["symbol"]
    scale = constants[file, rows[3]["symbol"]]
    limit, = [v for (_, n), v in constants.items() if n == rows[7]["symbol"]]
    return raw, rows, frame, cie, lsda, scale, limit


def qualify(directory, va, size, equal, spec, send, expected_lsda, read, image, fdes, imports):
    pad = -size % 16
    raw, rows, frame, cie, lsda, scale, limit = object_record(directory, size)
    if va == VA:
        assert scale == read(0x4593E0, 8) == struct.pack("<d", 0.1)
        assert limit == read(0x4679D0, 12) == bytes.fromhex("ded6ff7f7f510100ffc99a3b")
    f = fdes[va]
    assert f["end"] == va+size and f["next_index_upper_bound"] == va+size+pad
    assert read(f["end"], pad) == b"\xcc"*pad
    linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
    assert f["fde"]+4-c.word(linked, 4) == f["cie"]
    assert f["fde"]+8+c.word(linked, 8) == va
    assert c.word(frame, 12) == c.word(linked, 12) == size and frame[16] == linked[16] == 4
    assert frame[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
    assert cie[:19] == common[:19] and cie[23:] == common[23:]
    assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
    assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
    assert lsda.hex() == expected_lsda
    target = read(va, size)
    fields = [(*r, -4) for r in spec]
    placed = c.place(va, raw, rows, fields, target)
    stats = c.compare(raw, target, rows)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
    twins = [a for a, g in fdes.items() if g["end"]-a == size and
             c.compare(raw, read(a, size), rows)["relocation_qualified"]]
    assert twins == [va]
    print(f"{va:#x} {equal}/{size} raw, {len(spec)} placements, unique masked FDE, CFI and {len(lsda)} LSDA bytes agree")

    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    ins = list(engine.disasm(target, va))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-va: i for i in ins}
    assert sum(i.mnemonic == "call" for i in ins) == 11
    for off, kind, _, dest in spec:
        i = ends[off+4]
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == dest
            assert dest in fdes or dest == 0x63F0A50
        else:
            assert i.mnemonic in (("movsd", "lea") if kind == 2 else ("call",))
            assert i.disp_size == 4 and i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
            assert i.address + i.size + i.disp == dest
    for j in range(size+1):
        damaged, trial = bytearray(target), fields.copy()
        if j < size:
            damaged[j] ^= 1
        else:
            off, k, role, dst, add = fields[send]
            trial[send] = (off, k, role, dst+1, add)
        try:
            c.place(va, raw, rows, trial, damaged)
        except AssertionError:
            continue
        raise ValueError(f"corruption accepted at {j}")
    print(f"{size} mutations and shifted send rejected")
    record = dict(start=va, end=f["end"], fde=f, source_offset=0, source_body_sha256=c.sha(raw),
                  target_body_sha256=c.sha(target), target_hex=target.hex(), placed_sha256=placed,
                  relocations=rows, placements=fields, comparison=stats, masked_matches=twins,
                  target_frame=linked.hex(), source_frame=frame.hex(), source_cie=cie.hex(), target_cie=common.hex(),
                  lsda=lsda.hex())
    if va == VA:
        record.update(scale=scale.hex(), fallback=limit.hex(), caller=read(0x56048B7, 17).hex(),
                      relative=RELATIVE, imports=imports)
    else:
        record["source_hex"] = raw.hex()
        record["caller"] = read(VA+0x40, 5).hex()
        assert record["caller"][:2] == "e8"
        assert VA+0x45+c.word(read(VA+0x41, 4), 0) == va
    return record, raw


def main(directory, write):
    path = c.ROOT / "artifacts/node/115/hl-node"
    image = path.read_bytes()
    assert c.sha(image) == c.DIGEST
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sections = c.sections(image)

    def read(a, n):
        s, = [x for x in sections if x["address"] and
              x["address"] <= a and a+n <= x["address"] + x["size"]]
        k = a - s["address"] + s["offset"]
        return image[k:k+n]

    imports = {0x64DF508: (6, "memcpy"), 0x64EE178: (7, "_Unwind_Resume")}
    with path.open("rb") as stream:
        e = ELFFile(stream)
        dyn = e.get_section_by_name(".dynsym")
        found = {}
        for k in [".rela.dyn", ".rela.plt"]:
            for r in e.get_section_by_name(k).iter_relocations():
                a = r["r_offset"]
                if a in RELATIVE or a in imports:
                    assert a not in found
                    if a in RELATIVE:
                        assert r["r_info_type"] == 8 and r["r_info_sym"] == 0
                        assert r["r_addend"] == RELATIVE[a] and RELATIVE[a] in fdes
                    else:
                        assert (r["r_info_type"], dyn.get_symbol(r["r_info_sym"]).name) == imports[a]
                    found[a] = True
        assert set(found) == RELATIVE.keys() | imports.keys()
    for pc, op, dest in [(0x63F0A50, b"\xff\x25", 0x64EE178), (0x56048C2, b"\xff\x15", 0x64EBC40)]:
        code = read(pc, 6)
        assert code[:2] == op and pc+6+c.word(code, 2) == dest
    assert fdes[0x5601E50]["end"] >= 0x56048C8
    record, raw = qualify(directory / "route", VA, SIZE, 443, FIELDS, 8,
                          "ff9b21011a004a00004af602d50300c003180000d80308e80301e0030e00007f0000000000000000",
                          read, image, fdes, imports)
    helper, _ = qualify(directory / "forward", FORWARD, 406, 366, HANDOFF, 1,
                        "ff9b290122268801fa0200e00138fc020098024e0000e6020ffa0200ff020990030188030e00007f0000000000000000",
                        read, image, fdes, imports)
    print("callers, imported and relative slots, f64 and fallback checked")
    extra = dict(target_sha256=c.DIGEST, support=helper)
    result = dict(target_sha256=c.DIGEST, records=[record])
    for file, data in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw),
                       ("forward.json", (json.dumps(extra, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE / file).write_bytes(data)
        assert (HERE / file).read_bytes() == data
        print(file, c.sha(data))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
