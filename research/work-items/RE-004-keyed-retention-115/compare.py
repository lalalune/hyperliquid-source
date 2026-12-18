"""RE-004 static comparison of the keyed retention path in node #115."""
import capstone
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-aggregate-update-115"))
from check import ELFFile, c, check_operands, extract

ROOT, BRIDGE, LEAF, DRAIN = 0x44732A0, 0x3EC18C0, 0x3674A40, 0x390E190
TLS, GLOBAL = 0x5BBD780, 0x64E4E70
FREE, RESUME, NONE = 0x64DF4A0, 0x63F0A50, 0x64DF830
BINDINGS = {0x64E78B8: ROOT, 0x64E78C0: 0x3BFA110, GLOBAL: 0x5BBC210,
            FREE: 0x635DE30, NONE: 0x1680C10, 0x64DF6B8: 0x1680E80}
SPEC = {
    ROOT: ("5prune17h", 407, 379, [
        (0x32, 4, "split", 0x3CEB880), (0xa1, 9, "_rjem_sdallocx", FREE),
        (0xd7, 4, "10dying_next", DRAIN), (0x119, 4, "9call_once", TLS),
        (0x12f, 9, "15global_registry", GLOBAL),
        (0x166, 4, "bridge_producer_consumer6helper", BRIDGE),
        (0x193, 4, "_Unwind_Resume", RESUME)]),
    BRIDGE: ("24bridge_producer_consumer6helper17h", 343, 315, [
        (0x47, 4, "7replace", LEAF), (0x6a, 4, "9call_once", TLS),
        (0x8a, 9, "15global_registry", GLOBAL), (0x129, 4, "9in_worker", 0x3B91CB0),
        (0x141, 2, "anon.", 0x7A160F), (0x148, 2, "anon.", 0x646F068),
        (0x153, 9, "panic_fmt", 0x64DF6B8)]),
    LEAF: ("7replace17h", 250, 236, [
        (0x21, 4, "split_b", 0x3CEBEB0), (0x80, 9, "_rjem_sdallocx", FREE),
        (0xb7, 4, "10dying_next", DRAIN), (0xf6, 4, "_Unwind_Resume", RESUME)]),
    DRAIN: ("10dying_next", 938, 906, [
        *((i, 9, "_rjem_sdallocx", FREE) for i in (0xe9, 0x12e, 0x1f3, 0x388)),
        (0x38f, 2, ".data.rel.ro.", 0x646EBC0), (0x395, 9, "unwrap_failed", NONE),
        (0x39e, 2, ".data.rel.ro.", 0x646EC38), (0x3a4, 9, "unwrap_failed", NONE)]),
}


def objects(directory):
    functions, data = {}, {}
    for path in sorted(directory.glob("keyed.keyed.*.rcgu.o")):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            for s in e.iter_sections():
                if s.name.startswith(".text."):
                    name = s.name[6:]
                    if name in ("split", "split_b") or any(v[0] in name for v in SPEC.values()):
                        assert name not in functions
                        lsda = e.get_section_by_name(".gcc_except_table." + name)
                        functions[name] = (*extract(e, s.name), lsda.data() if lsda else b"")
            for sym in e.get_section_by_name(".symtab").iter_symbols():
                idx = sym["st_shndx"]
                if type(idx) == int and sym.name.startswith("anon.") and sym["st_size"] in (9, 24):
                    off = sym["st_value"]
                    data[sym.name] = e.get_section(idx).data()[off:off + sym["st_size"]]
    return functions, data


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
    assert all(ptr[k] == dst and dst in fdes for k, dst in BINDINGS.items())
    assert fdes[0x2BDF8F0]["end"] == 0x2BEAFA1
    caller = read(0x2BE2500, 76)
    assert caller[7:17] == bytes.fromhex("4c69f0100500004c8b3d")
    assert 0x2BE2515 + c.word(caller, 17) == 0x64E78B8
    assert caller[32:44] == bytes.fromhex("4c8da71005000089de41ffd7")
    assert caller[-8:-4] == bytes.fromhex("89deff15") and 0x2BE254C+c.word(caller, 72) == 0x64E78C0
    assert read(RESUME, 2) == b"\xff\x25" and RESUME+6+c.word(read(RESUME, 6), 2) == 0x64EE178
    with path.open("rb") as stream:
        e = ELFFile(stream)
        r, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert r["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    locations = {}
    for a, suffix, line, col in [(0x646EBC0, b"btree/navigate.rs", 600, 48),
                                 (0x646EC38, b"btree/navigate.rs", 198, 39),
                                 (0x646F068, b"rayon/src/slice/mod.rs", 984, 40)]:
        n, l, k = struct.unpack("<QII", read(a+8, 16))
        assert read(ptr[a], n).endswith(suffix) and (l, k) == (line, col)
        locations[hex(a)] = [ptr[a], n, suffix.decode(), line, col]

    def qualify(a, functions):
        token, size, equal, spec = SPEC[a]
        name, = [k for k in functions if token in k]
        b, rel, frame, cie, lsda = functions[name]
        f = fdes[a]
        assert len(b) == f["end"] - a == size
        target = read(a, size)
        fields = [(*row, -4) for row in spec]
        placed = c.place(a, b, rel, fields, target)
        if a != DRAIN:
            check_operands(a, target, fields)
        else:
            # Two references load the GOT entry into RBX before calling it.
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            insns = list(md.disasm(target, a))
            assert sum(i.size for i in insns) == size
            by_end = {i.address+i.size: i for i in insns}
            for off, kind, _, dst, _ in fields:
                ins = by_end[a+off+4]
                op = "mov" if off in (0xe9, 0x1f3) else "lea" if kind == 2 else "call"
                assert ins.mnemonic == op and ins.disp_size == 4
                assert ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP
                assert a+off+4+ins.disp == dst
            uses = [(i.address, i.mnemonic) for i in insns if "rbx" in i.op_str]
            assert uses == [(0x390E199, "push"), (0x390E276, "mov"), (0x390E295, "call"),
                            (0x390E380, "mov"), (0x390E3BA, "call"), (0x390E451, "pop")]
            assert sum(i.mnemonic == "call" for i in insns) == 6
        assert all(addr in fdes or addr == RESUME for _, kind, _, addr, _ in fields if kind == 4)
        stats = c.compare(b, target, rel)
        assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == equal
        linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
        assert f["fde"]+4-c.word(linked, 4) == f["cie"]
        assert f["fde"]+8+c.word(linked, 8) == a
        assert c.word(frame, 12) == c.word(linked, 12) == size
        if f["lsda"] is not None:
            assert frame[16] == linked[16] == 4
            assert frame[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
            assert cie[:19] == common[:19] and cie[23:] == common[23:]
            assert f["fde"]+17+c.word(linked, 17) == f["lsda"]
            assert lsda and read(f["lsda"], len(lsda)) == lsda
        else:
            assert not lsda and linked[12:] == frame[12:] and cie == common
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
        return b, dict(symbol=name, start=a, end=f["end"], fde=f, source_body_sha256=c.sha(b),
                       target_body_sha256=c.sha(target), placed_sha256=placed, target_hex=target.hex(),
                       source_frame=frame.hex(), target_frame=linked.hex(), source_cie=cie.hex(),
                       target_cie=common.hex(), lsda=lsda.hex(), relocations=rel, placements=fields,
                       comparison=stats, masked_matches=twins)

    seven, data = objects(directory / "7")
    four, _ = objects(directory / "4")
    raw, root = qualify(ROOT, seven)
    assert root["masked_matches"] == [ROOT]
    root["source_offset"] = 0
    support = []
    for addr, functions in [(BRIDGE, seven), (LEAF, seven), (DRAIN, four)]:
        b, row = qualify(addr, functions)
        row.update(source_hex=b.hex(), units=7 if functions is seven else 4)
        support.append(row)
    bridge, leaf, drain = support
    symbols = lambda r: [i["symbol"] for i in r["relocations"]]
    assert symbols(root)[5] == bridge["symbol"] and symbols(bridge)[0] == leaf["symbol"]
    assert symbols(root)[2] == symbols(leaf)[2]
    assert symbols(root)[3:5] == symbols(bridge)[1:3]
    assert symbols(root)[0] == "split" and symbols(leaf)[0] == "split_b"
    assert data[symbols(bridge)[4]] == read(0x7A160F, 9) == b"mid > len"
    assert data[symbols(bridge)[5]][16:] == read(0x646F078, 8)
    assert read(TLS, 17) == bytes.fromhex("64488b042500000000488d8078fbffffc3")
    gaps = {}
    for n, funcs in [(7, seven), (4, four)]:
        for a, token in [(0x3CEB880, "split"), (0x3CEBEB0, "split_b"),
                         (DRAIN if n == 7 else BRIDGE, "10dying_next" if n == 7 else "6helper17h")]:
            name, = [k for k in funcs if k == token or (token.startswith(("10", "6")) and token in k)]
            b = funcs[name][0]
            target = read(a, fdes[a]["end"]-a)
            assert len(b) != len(target)
            gaps[f"{n}-{a:#x}"] = [len(b), len(target), c.sha(b), c.sha(target)]
            print(n, "CGUs", hex(a), len(b), "vs", len(target), "unmatched")
    records = dict(target_sha256=c.DIGEST, records=[root], support=support, gaps=gaps,
                   caller=caller.hex(), relative=BINDINGS, locations=locations)
    for file, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()), ("bodies.bin", raw)]:
        if write:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
