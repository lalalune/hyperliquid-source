"""Static #115 quote token and flag write."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x3CD8900


def sha(b):
    return hashlib.sha256(b).hexdigest()


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("quote.quote.*.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or (sym.name != "enable" and "8set_flag" not in sym.name):
                    continue
                idx = sym["st_shndx"]
                section = e.get_section(idx)
                assert sym["st_value"] == 0 and section.data_size == sym["st_size"]
                rel = e.get_section_by_name(".rela" + section.name)
                rows = []
                if rel:
                    assert rel["sh_info"] == idx
                    for r in rel.iter_relocations():
                        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                         addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name or
                                         e.get_section(table.get_symbol(r["r_info_sym"])["st_shndx"]).name))
                pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                eh = e.get_section_by_name(".eh_frame").data()
                at = pc["r_offset"] - 8
                lsda = e.get_section_by_name(".gcc_except_table." + sym.name).data()
                yield sym.name, section.data(), rows, frame(eh, at), lsda


def place(va, body, rows, expected, target):
    placed = bytearray(body)
    for r, (off, kind, part, dst, addend) in zip(rows, expected, strict=True):
        assert part in r["symbol"]
        assert (r["offset"], r["kind"], r["addend"], r["width"]) == (off, kind, addend, 4)
        assert word(body, off) == 0
        struct.pack_into("<i", placed, off, dst + addend - va - off)
    assert placed == target
    return sha(placed)


ROOT_VA = 0x3C497C0
FIELDS = [
    (0xc8, 4, "from_iter", 0x3daa110),
    (0x147, 4, "dying_next", 0x3907b70),
    (0x187, 4, "binary_search_by", 0x4556d70),
    (0x1dc, 4, "from_iter", 0x38845e0),
    (0x24f, 4, "insert_mut", 0x4548df0),
    (0x270, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x2d7, 4, "dying_next", 0x3907b70),
    (0x39e, 4, "insert_entry", 0x3706800),
    (0x3d8, 2, ".rodata.", 0x7c624d),
    (0x3df, 2, ".data.rel.ro.", 0x647dc88),
    (0x3ea, 9, "expect_failed", 0x64df770),
    (0x408, 4, "_Unwind_Resume", 0x63f0a50),
    (0x428, 4, "_Unwind_Resume", 0x63f0a50),
]
PREFIX = [
    (0xa5, 2, ".rodata.", 0x7bc21f),
    (0x16c, 4, "binary_search_by", 0x4556d70),
    (0x1ba, 2, ".rodata.", 0x7bc208),
    (0x1eb, 4, "8set_flag", VA),
    (0x2ac, 4, "from_iter", 0x3dad670),
    (0x357, 4, "dying_next", 0x39094e0),
    (0x3b8, 4, "binary_search_by", 0x4551b00),
]


def support(path, wanted, read, fdes):
    results = {}
    for file in sorted(path.glob("quote.quote.*.o")):
        with file.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")
            for name, va in wanted.items():
                for sym in tab.get_symbol_by_name(name) or []:
                    idx = sym["st_shndx"]
                    if type(idx) != int:
                        continue
                    sec = elf.get_section(idx)
                    raw = sec.data()
                    assert sym["st_value"] == 0 and sym["st_size"] == len(raw)
                    assert len(raw) == fdes[va]["end"] - va
                    dest = read(va, len(raw))
                    rel = elf.get_section_by_name(".rela" + sec.name)
                    fields = []
                    for r in rel.iter_relocations() if rel else []:
                        assert r["r_info_type"] in (2, 4, 9)
                        sub = tab.get_symbol(r["r_info_sym"])
                        fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                           symbol=sub.name or elf.get_section(sub["st_shndx"]).name,
                                           addend=r["r_addend"]))
                    stats = compare(raw, dest, fields)
                    assert stats["relocation_qualified"] and va not in results
                    results[va] = dict(symbol=name, fde=fdes[va], source_hex=raw.hex(),
                                       target_hex=dest.hex(), relocations=fields, **stats)
    assert set(results) == set(wanted.values())
    return dict(sorted(results.items()))


def main():
    path = Path(sys.argv[1])
    found = {n: rest for n, *rest in symbols(path)}
    name, = found.keys() - {"enable"}
    body, rows, obj, lsda = found[name]
    outer, calls, outer_obj, outer_lsda = found["enable"]
    assert calls[3]["symbol"] == name and rows[1]["symbol"] == rows[6]["symbol"]
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    secs = {s["name"]: s for s in sections(image)}
    text = secs[".text"]
    assert text["address"] - text["offset"] == 4096
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(va, size):
        assert text["address"] <= va and va + size <= text["address"] + text["size"]
        return image[va-4096:va-4096+size]

    def check_frame(va, size, candidate, padding):
        f = fdes[va]
        assert f["end"] == va+size and f["next_index_upper_bound"] == va+size+padding
        assert read(va+size, padding) == b"\xcc"*padding
        linked = frame(image, f["fde"])
        assert f["fde"]+8+word(linked, 8) == va and word(linked, 12) == size
        assert f["fde"]+4-word(linked, 4) == f["cie"]
        assert linked[16] == candidate[16] == 4
        assert candidate[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
        assert f["fde"]+17+word(linked, 17) == f["lsda"]
        return linked

    linked = check_frame(VA, 1068, obj, 4)
    root_frame = check_frame(ROOT_VA, 1582, outer_obj, 2)
    f = fdes[VA]
    assert word(obj, 12) == len(body) == 1068
    assert lsda.hex() == "ffff011d00c0020000c0020b8c0800cb0285030000d0050bee0700db05d1020000000000"
    assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
    target = read(VA, 1068)
    expected = [(*row, -4) for row in FIELDS]
    placed = place(VA, body, rows, expected, target)
    metrics = compare(body, target, rows)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 1020
    twins = [v for v, g in fdes.items() if g["end"] - v == 1068
             and compare(body, read(v, 1068), rows)["relocation_qualified"]]
    assert twins == [VA]
    for _, kind, _, dst in FIELDS + PREFIX:
        if kind == 4 and dst != 0x63f0a50:
            assert dst in fdes
    root = read(ROOT_VA, 1582)
    assert word(outer_obj, 12) == len(outer) == 1549
    # Only compare corresponding operands before the first changed branch width.
    prefix = bytearray(outer[:0x3bc])
    for r, (off, kind, part, dst) in zip(calls[:7], PREFIX, strict=True):
        assert part in r["symbol"] and (off, kind, -4) == (r["offset"], r["kind"], r["addend"])
        assert word(prefix, off) == 0
        struct.pack_into("<i", prefix, off, dst-ROOT_VA-off-4)
    diff = [i for i, b in enumerate(prefix) if root[i] != b]
    assert diff == [0x1c, 0x7e, 0x3a4, 0x3a5]
    for at, dst in [(0x3c49bd8, 0x387ca60), (0x3c49bf6, 0x3935f50), (0x3c49d57, 0x3f19b30)]:
        assert read(at, 1) == b"\xe8" and at + 5 + word(read(at, 5), 1) == dst and dst in fdes
    rela = secs[".rela.dyn"]
    expect = {0x64e7cc8: ROOT_VA, 0x64df4a0: 0x635de30, 0x64df770: 0x1680bd0,
              0x64df830: 0x1680c10, 0x64df620: 0x1680cbf,
              0x647dc88: 0x4402cd, 0x64768d8: 0x432b6f, 0x6476678: 0x432b6f}
    got = {p:a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
           if k == 8 and p in expect}
    assert got == expect
    for addr, label, line, column in [(0x647dc88, b"base/src/l1_map/entry.rs", 64, 17),
                                     (0x64768d8, b"l1/src/spot_meta.rs", 119, 33),
                                     (0x6476678, b"l1/src/spot_meta.rs", 590, 25)]:
        assert image[got[addr]:got[addr]+len(label)] == label
        assert struct.unpack_from("<QII", image, addr-8192+8) == (len(label), line, column)
    for addr, label, row in [(0x7bc21f, b"quote token deployer trading fee is not zero", calls[0]),
                             (0x7bc208, b"quote token not allowed", calls[2]),
                             (0x7c624d, b"Out of bounds access", rows[8])]:
        assert image[addr:addr+len(label)] == label
        actual = []
        for file in sorted(path.glob("quote.quote.*.o")):
            with file.open("rb") as stream:
                section = ELFFile(stream).get_section_by_name(row["symbol"])
                if section:
                    actual.append(section.data())
        assert actual == [label]
    callers = {}
    for addr in (0x2c5314b, 0x55c3a9b, 0x55c42bb):
        call = read(addr, 6)
        assert call[:2] == b"\xff\x15" and addr+6+word(call, 2) == 0x64e7cc8
        assert read(addr+6, 6) == bytes.fromhex("66813c24a201")
        callers[hex(addr)] = read(addr-56, 68).hex()
    assert len({b[:112] for b in callers.values()}) == 1
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        e = ELFFile(stream)
        plt = e.get_section_by_name(".plt")
        stub = plt.data()[0x63F0A50-plt["sh_addr"]:][:6]
        assert stub[:2] == b"\xff\x25" and 0x63F0A56+word(stub, 2) == 0x64EE178
        jump, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert jump["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    mutations = [0, 0x186, 0x1db, 0x24e, 0x39d, 0x427] + [r["offset"] for r in rows]
    for off in mutations:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            place(VA, body, rows, expected, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    helpers = support(path, {r["symbol"]: d[3] for r, d in [
        (rows[0], FIELDS[0]), (rows[2], FIELDS[2]), (rows[7], FIELDS[7]),
        (calls[4], PREFIX[4]), (calls[6], PREFIX[6])]}, read, fdes)
    offset = fdes[ROOT_VA]["lsda"]
    root_lsda = image[offset:offset+36]
    assert root_lsda[:4] == bytes.fromhex("ffff011d") and outer_lsda != root_lsda
    parent = dict(fde=fdes[ROOT_VA], source_fde=outer_obj.hex(), target_fde=root_frame.hex(),
                  source_lsda=outer_lsda.hex(), target_lsda=root_lsda.hex(), extent_mismatch=True,
                  source_hex=outer.hex(), target_hex=root.hex(), source_sha256=sha(outer),
                  target_sha256=sha(root), relocations=calls, prefix_placements=PREFIX,
                  prefix_residual_offsets=diff, callers=callers)
    record = dict(start=VA, end=VA+1068, source_offset=0, file_offset=VA-4096,
                  symbol=name, placements=expected, fde=f, source_fde=obj.hex(), target_fde=linked.hex(),
                  lsda=lsda.hex(), source_body_sha256=sha(body), target_body_sha256=sha(target),
                  target_hex=target.hex(), placed_sha256=placed, relocations=rows,
                  masked_matches=twins, got=got, mutations=mutations, **metrics)
    data = dict(target_sha256=DIGEST, records=[record], quote_enable=parent, helper_checks=helpers)
    for file, payload in [("census.json", (json.dumps(data, indent=2)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload, file
        print(file, sha(payload))
    print("RE-004 #115", DIGEST, "0x3cd8900 1020/1068 raw, 1068 placed")
    print("CFI, LSDA, unique match, 19 mutations PASS")
    print("0x3c497c0 extent mismatch 1549/1582, 3 callers, prefix residuals", diff)
    for va, r in helpers.items():
        print("support", hex(va), r["raw_equal_bytes"], "/", len(bytes.fromhex(r["source_hex"])))


if __name__ == "__main__":
    main()
