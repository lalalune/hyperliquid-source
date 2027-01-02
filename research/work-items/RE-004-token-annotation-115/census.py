"""Static #115 token annotation transition."""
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
VA = 0x3C4A260
WINDOW_PREFIX = "node115-re004-token-annotation-"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "3c4a260", "component": "assets", "target": "node115",
        "label": "Daily token annotation update (0x3c4a260)",
        "start": VA, "end": VA + 799, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": 799, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE, Rust STT_FUNC and corresponding CFI",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("annotation.annotation.*.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or (sym.name != "update" and "drop_in_place$LT$annotation..Annotation" not in sym.name):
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
                if sym.name != "update":
                    yield sym.name, section.data(), rows, None, None
                    continue
                pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                eh = e.get_section_by_name(".eh_frame").data()
                at = pc["r_offset"] - 8
                lsda = e.get_section_by_name(".gcc_except_table." + sym.name).data()
                yield sym.name, section.data(), rows, frame(eh, at), lsda


DROP = 0x3D0BFF0
FREE = 0x64DF4A0
FIELDS = [
    (0x114, 2, ".LCPI", 0x459AC0, -4),
    (0x11a, 9, "duration_from_seconds", 0x64E0F70, -4),
    (0x177, 9, "overflowing_add_signed", 0x64E0F78, -4),
    (0x1ec, 9, "NaiveDate8add_days", 0x64E0AA0, -4),
    (0x22b, 2, "anon.", 0x4679D0, -4),
    (0x232, 2, "anon.", 0x4679D0, 4),
    (0x239, 2, "anon.", 0x4679D0, 0),
    (0x2bb, 4, "drop_in_place", DROP, -4),
    (0x2d0, 2, ".rodata.", 0x7BC26F, -4),
    (0x2e4, 4, "drop_in_place", DROP, -4),
    (0x300, 2, ".data.rel.ro.", 0x64768F0, -4),
    (0x306, 9, "unwrap_failed", 0x64DF830, -4),
    (0x313, 4, "drop_in_place", DROP, -4),
    (0x31b, 4, "_Unwind_Resume", 0x63F0A50, -4),
]
RELEASE = [(i, 9, "_rjem_sdallocx", FREE, -4) for i in (28, 49, 75, 99, 175)]


def place(va, body, rows, expected, target):
    placed = bytearray(body)
    for r, (off, kind, part, dst, addend) in zip(rows, expected, strict=True):
        assert part in r["symbol"]
        assert (r["offset"], r["kind"], r["addend"], r["width"]) == (off, kind, addend, 4)
        assert word(body, off) == 0
        struct.pack_into("<i", placed, off, dst + addend - va - off)
    assert placed == target
    return sha(placed)


def const_bytes(path, name, size):
    for file in sorted(path.glob("annotation.node115_base*.o" if name.startswith("anon.") else "annotation.annotation.*.o")):
        with file.open("rb") as stream:
            e = ELFFile(stream)
            section = e.get_section_by_name(name)
            if section is not None:
                return section.data()[:size]
            for s in e.get_section_by_name(".symtab").get_symbol_by_name(name) or []:
                if type(s["st_shndx"]) is int:
                    start = s["st_value"]
                    return e.get_section(s["st_shndx"]).data()[start:start+size]
    raise AssertionError(name)


def main():
    path = Path(sys.argv[1])
    found = dict((n, rest) for n, *rest in symbols(path))
    body, rows, obj, lsda = found["update"]
    drop, = found.keys() - {"update"}
    assert all(rows[i]["symbol"] == ".text." + drop for i in (7, 9, 12))
    assert rows[4]["symbol"] == rows[5]["symbol"] == rows[6]["symbol"]
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    secs = {s["name"]: s for s in sections(image)}
    text = secs[".text"]
    assert text["address"] - text["offset"] == 4096
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(va, size):
        assert text["address"] <= va and va + size <= text["address"] + text["size"]
        return image[va-4096:va-4096+size]

    f = fdes[VA]
    assert f["end"] == VA+799 and f["next_index_upper_bound"] == VA+800 and read(VA+799, 1) == b"\xcc"
    linked = frame(image, f["fde"])
    assert f["fde"]+8+word(linked, 8) == VA and word(linked, 12) == 799
    assert f["fde"]+4-word(linked, 4) == f["cie"]
    assert linked[16] == 4 and obj[12:17] == linked[12:17] and obj[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0")
    assert f["fde"]+17+word(linked, 17) == f["lsda"]
    assert lsda.hex() == "ffff010c9002fa038c06008a06150000"
    assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
    target = read(VA, 799)
    placed = place(VA, body, rows, FIELDS, target)
    metrics = compare(body, target, rows)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 746
    twins = [v for v, g in fdes.items() if g["end"] - v == 799
             and compare(body, read(v, 799), rows)["relocation_qualified"]]
    assert twins == [VA]
    code, fields = found[drop][:2]
    assert fdes[DROP]["end"] == DROP + len(code) == DROP + 189
    other = read(DROP, 189)
    support = dict(fde=fdes[DROP], source_hex=code.hex(), target_hex=other.hex(),
                   relocations=fields, placed_sha256=place(DROP, code, fields, RELEASE, other),
                   **compare(code, other, fields))
    assert support["raw_equal_bytes"] == 169
    rela = secs[".rela.dyn"]
    expect = {0x64E7CF8: VA, 0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0,
              0x64E0AA0: 0x16290D0, FREE: 0x635DE30, 0x64DF830: 0x1680C10,
              0x64768F0: 0x432B6F}
    got = {p:a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
           if k == 8 and p in expect}
    assert got == expect
    assert image[0x432B6F:0x432B6F+19].endswith(b"l1/src/spot_meta.rs")
    assert struct.unpack_from("<QII", image, 0x64768F0-8192+8) == (19, 125, 37)
    constants = {}
    for index, raw in [(0, struct.pack("<d", 86400.0)), (4, struct.pack("<III", 0x7fffd6de, 86399, 999999999)),
                       (8, b"can only change token annotation once per day")]:
        addr = FIELDS[index][3]
        assert raw == image[addr:addr+len(raw)] == const_bytes(path, rows[index]["symbol"], len(raw))
        constants[hex(addr)] = raw.hex()
    callers = {}
    for addr in (0x2C544D9, 0x55C62F9, 0x55C6449):
        call = read(addr, 6)
        assert call[:2] == b"\xff\x15" and addr+6+word(call, 2) == 0x64E7CF8
        callers[hex(addr)] = read(addr-32, 38).hex()
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        e = ELFFile(stream)
        plt = e.get_section_by_name(".plt")
        stub = plt.data()[0x63F0A50-plt["sh_addr"]:][:6]
        assert stub[:2] == b"\xff\x25" and 0x63F0A56+word(stub, 2) == 0x64EE178
        jump, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert jump["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    for off in [0x18, 0x28, 0xe0, 0x254, 0x2cb] + [r["offset"] for r in rows]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            place(VA, body, rows, FIELDS, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    record = dict(start=VA, end=VA+799, source_offset=0, file_offset=VA-4096,
                  symbol="update", constants=constants, placements=FIELDS, fde=f, source_fde=obj.hex(), target_fde=linked.hex(),
                  lsda=lsda.hex(), source_body_sha256=sha(body), target_body_sha256=sha(target),
                  target_hex=target.hex(), placed_sha256=placed, relocations=rows,
                  support=support, masked_matches=twins, got=got, callers=callers, **metrics)
    data = dict(target_sha256=DIGEST, records=[record])
    for file, payload in [("census.json", (json.dumps(data, indent=2)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, sha(payload))
    print("RE-004 #115", DIGEST, "0x3c4a260", metrics["raw_equal_bytes"], "/799 raw, 799 placed")
    print("CFI, LSDA, 3 GOT callers, unique match, destructor, 19 mutations PASS")


if __name__ == "__main__":
    main()
