"""Compare the full #115 quote-enable FDE and follow the emitted calls."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-004-quote-enable-115"
sys.path.insert(0, str(OLD))
import census as c

VA = c.ROOT_VA
SIZE = 1582
FIELDS = c.PREFIX + [
    (0x419, 4, "from_iter", 0x387CA60),
    (0x437, 4, "Drop", 0x3935F50),
    (0x494, 9, "_rjem_sdallocx", 0x64DF4A0),
    (0x598, 4, "or_insert", 0x3F19B30),
    (0x5B3, 2, ".data.rel.ro.", 0x64768D8),
    (0x5B9, 9, "unwrap_failed", 0x64DF830),
    (0x5C0, 2, ".data.rel.ro.", 0x6476678),
    (0x5C9, 9, "panic_bounds_check", 0x64DF620),
    (0x5F8, 4, "_Unwind_Resume", 0x63F0A50),
    (0x62A, 4, "_Unwind_Resume", 0x63F0A50),
]


def exception_info(obj, image, fde, frame, lsda):
    linked = c.frame(image, fde["fde"])
    cie = c.frame(image, fde["cie"])
    assert c.word(linked, 12) == c.word(frame, 12) == SIZE
    assert fde["fde"] + 8 + c.word(linked, 8) == VA
    assert fde["fde"] + 4 - c.word(linked, 4) == fde["cie"]
    assert fde["fde"] + 17 + c.word(linked, 17) == fde["lsda"]
    assert linked[16] == frame[16] == 4 and linked[21:] == frame[21:]
    assert len(lsda) == 36 and lsda == image[fde["lsda"]:fde["lsda"]+36]
    eh = obj.get_section_by_name(".eh_frame").data()
    tab = obj.get_section_by_name(".symtab")
    fields = {}
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = tab.get_symbol(r["r_info_sym"])
        key = sym.name or obj.get_section(sym["st_shndx"]).name
        fields[key] = (r["r_offset"], r["r_info_type"], r["r_addend"])
    at = fields[".text.enable"][0] - 8
    assert c.frame(eh, at) == frame
    base = at + 4 - c.word(frame, 4)
    raw = c.frame(eh, base)
    assert fields[".text.enable"] == (at+8, 2, 0)
    assert fields[".gcc_except_table.enable"] == (at+17, 2, 0)
    assert fields["DW.ref.rust_eh_personality"] == (base+19, 2, 0)
    assert raw[:19] == cie[:19] and raw[19:23] == bytes(4) and raw[23:] == cie[23:]
    return dict(source_fde=frame.hex(), target_fde=linked.hex(), source_cie=raw.hex(),
                target_cie=cie.hex(), lsda=lsda.hex(),
                personality_slot=hex(fde["cie"]+19+c.word(cie, 19)))


def definitions(path, wanted):
    if not wanted:
        raise ValueError("no wanted definitions")
    for file in sorted(path.glob("quote.quote.*.o")):
        with file.open("rb") as stream:
            obj = ELFFile(stream)
            table = obj.get_section_by_name(".symtab")
            for name, dst in wanted.items():
                for sym in table.get_symbol_by_name(name) or []:
                    idx = sym["st_shndx"]
                    if not isinstance(idx, int):
                        continue
                    section = obj.get_section(idx)
                    assert sym["st_value"] == 0 and section.data_size == sym["st_size"]
                    rows = []
                    rel = obj.get_section_by_name(".rela" + section.name)
                    if rel:
                        assert rel["sh_info"] == idx
                        for r in rel.iter_relocations():
                            sub = table.get_symbol(r["r_info_sym"])
                            rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                             addend=r["r_addend"], symbol=sub.name or
                                             obj.get_section(sub["st_shndx"]).name))
                    yield obj, name, dst, section.data(), rows


def main(path, write):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(image) == c.DIGEST
    prior = json.loads((OLD / "census.json").read_text())
    assert prior["target_sha256"] == c.DIGEST
    old = prior["quote_enable"]
    assert len(bytes.fromhex(old["source_hex"])) == 1549 and old["extent_mismatch"]
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    f = fdes[VA]
    assert f == old["fde"] and f["end"] == VA + SIZE and f["next_index_upper_bound"] == VA + SIZE + 2
    secs = {s["name"]: s for s in c.sections(image)}

    def read(a, n):
        sec, = [s for s in secs.values() if s["address"] and
                s["address"] <= a and a+n <= s["address"]+s["size"]]
        pos = a - sec["address"] + sec["offset"]
        return image[pos:pos+n]

    target = read(VA, SIZE)
    assert target.hex() == old["target_hex"] and read(f["end"], 2) == b"\xcc\xcc"
    symbols = {name: data for name, *data in c.symbols(path)}
    body, rows, frame, lsda = symbols["enable"]
    assert len(body) == SIZE and len(rows) == 17
    expected = [(*r, -4) for r in FIELDS]
    placed = c.place(VA, body, rows, expected, target)
    metrics = c.compare(body, target, rows)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 1520
    twins = [a for a, g in fdes.items() if g["end"]-a == SIZE and
             c.compare(body, read(a, SIZE), rows)["relocation_qualified"]]
    assert twins == [VA]
    for off in range(SIZE):
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            c.place(VA, body, rows, expected, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    bad = expected.copy()
    off, kind, role, dst, addend = bad[8]
    bad[8] = (off, kind, role, dst+1, addend)
    try:
        c.place(VA, body, rows, bad, target)
    except AssertionError:
        pass
    else:
        raise AssertionError("shifted destructor accepted")

    rela = secs[".rela.dyn"]
    ptr = {p:a for p,k,a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    got = {0x64E7CC8: VA, 0x64DF4A0: 0x635DE30, 0x64DF830: 0x1680C10, 0x64DF620: 0x1680CBF}
    assert all(ptr[p] == a and a in fdes for p, a in got.items())
    for addr, raw in old["callers"].items():
        site = int(addr, 16)
        assert read(site-56, 68).hex() == raw and read(site, 2) == b"\xff\x15"
        assert site + 6 + c.word(read(site, 6), 2) == 0x64E7CC8
        assert read(site+6, 6).hex() == "66813c24a201"
    assert len(old["callers"]) == 3
    for a, line, col in [(0x64768D8, 119, 33), (0x6476678, 590, 25)]:
        size, l, k = struct.unpack("<QII", read(a+8, 16))
        assert (l, k) == (line, col) and read(ptr[a], size) == b"l1/src/spot_meta.rs"
    with (c.ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        stub = read(0x63F0A50, 6)
        assert stub[:2] == b"\xff\x25"
        slot = 0x63F0A56 + c.word(stub, 2)
        jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        assert jump["r_info_type"] == 7
        assert elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    frames = []
    for obj, _, _, _, _ in definitions(path, {"enable": VA}):
        frames.append(exception_info(obj, image, f, frame, lsda))
        for i, label in [(0, b"quote token deployer trading fee is not zero"), (2, b"quote token not allowed")]:
            assert obj.get_section_by_name(rows[i]["symbol"]).data() == label == read(FIELDS[i][3], len(label))
    unwind, = frames
    wanted = {rows[i]["symbol"]: FIELDS[i][3] for i in (1, 3, 4, 5, 6, 7, 8, 10)}
    support = {}
    for obj, name, a, raw, fields in definitions(path, wanted):
        dest = read(a, fdes[a]["end"]-a)
        assert a not in support
        entry = dict(symbol=name, fde=fdes[a], source_hex=raw.hex(), target_hex=dest.hex(), relocations=fields)
        if len(raw) == len(dest):
            stats = c.compare(raw, dest, fields)
            if a == 0x39094E0:
                assert not stats["relocation_qualified"] and len(stats["non_relocation_difference_offsets"]) == 766
            else:
                assert stats["relocation_qualified"]
            entry.update(stats)
            if a == c.VA:
                assert raw == (OLD / "bodies.bin").read_bytes()
                c.place(a, raw, fields, [(*r, -4) for r in c.FIELDS], dest)
            if a == 0x3935F50:
                c.place(a, raw, fields, [(0x77, 4, "dying_next", 0x39094E0, -4)], dest)
                assert fields[0]["symbol"] == rows[5]["symbol"]
        else:
            assert (a, len(raw), len(dest)) in [(0x387CA60, 408, 409), (0x3F19B30, 241, 232)]
            entry["extent_mismatch"] = True
        support[a] = entry
        print("support", hex(a), len(raw), len(dest), "raw equal", entry.get("raw_equal_bytes", "unaligned"))
    assert len(support) == len(wanted) == 8
    record = dict(start=VA, end=f["end"], fde=f, target_hex=target.hex(), source_offset=0,
                  source_body_sha256=c.sha(body), target_body_sha256=c.sha(target), placed_sha256=placed,
                  relocations=rows, placements=expected, comparison=metrics, unwind=unwind,
                  callers=old["callers"], got=got, masked_matches=twins, byte_mutations=SIZE)
    data = dict(target_sha256=c.DIGEST, records=[record], support=support)
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if write:
            (HERE / filename).write_bytes(payload)
        assert (HERE / filename).read_bytes() == payload
        print(filename, c.sha(payload))
    print("RE-004 #115", c.DIGEST, hex(VA), "1520/1582 raw, 17 placements, 1582/1582 placed")
    print("CFI, LSDA, 3 callers, 1582 mutations, shifted tree destructor and twin scan PASS")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
