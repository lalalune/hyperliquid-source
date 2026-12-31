"""Static #115 spot-price conversion."""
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
VA = 0x3C476A0
WINDOW_PREFIX = "node115-re004-spot-price-"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "3c476a0", "component": "assets", "target": "node115",
        "label": "Spot price from float and token precision (0x3c476a0)",
        "start": VA, "end": VA + 790, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": 790, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE, Rust STT_FUNC and corresponding CFI",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("price.*.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or (sym.name != "convert" and "base2_to_decimal" not in sym.name):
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
                yield sym.name, section.data(), rows, frame(eh, at)


DEC = 0x5C43C60
FIELDS = [
    (0xca, 4, "base2_to_decimal", DEC, -4),
    (0x102, 2, "anon.", 0x4553C0, 0),
    (0x10d, 2, "anon.", 0x4553C0, 8),
    (0x142, 4, "drop_in_place$LT$units..Failure", 0x42320D0, -4),
    (0x1d9, 9, "units5scale", 0x64E6468, -4),
    (0x210, 4, "drop_in_place$LT$units..Failure", 0x3D57B80, -4),
    (0x280, 4, "drop_in_place$LT$units..Failure", 0x3D57B80, -4),
    (0x2ef, 2, ".data.rel.ro.", 0x64768D8, -4),
    (0x2f5, 9, "unwrap_failed", 0x64DF830, -4),
    (0x2fc, 2, ".data.rel.ro.", 0x6476678, -4),
    (0x305, 9, "panic_bounds_check", 0x64DF620, -4),
    (0x30c, 2, ".data.rel.ro.", 0x6476A30, -4),
    (0x312, 9, "panic_const_sub_overflow", 0x64DF848, -4),
]
BASE_FIELDS = [
    (0x589, 2, ".data.rel.ro.", 0x64C10A0, -4),
    (0x58f, 9, "panic_const_sub_overflow", 0x64DF848, -4),
    (0x596, 2, ".data.rel.ro.", 0x64C10B8, -4),
    (0x59c, 9, "panic_const_add_overflow", 0x64DF520, -4),
    (0x5a3, 2, ".data.rel.ro.", 0x64C10D0, -4),
    (0x5a9, 9, "panic_const_add_overflow", 0x64DF520, -4),
]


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
    for file in path.glob("price.rust_decimal*.o"):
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
    found = {n: rest for n, *rest in symbols(path)}
    body, rows, obj = found["convert"]
    helper = rows[0]["symbol"]
    assert rows[1]["symbol"] == rows[2]["symbol"]
    assert rows[5]["symbol"] == rows[6]["symbol"] != rows[3]["symbol"]
    assert const_bytes(path, rows[1]["symbol"], 16) == bytes(16)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    secs = {s["name"]: s for s in sections(image)}
    text = secs[".text"]
    assert text["address"] - text["offset"] == 4096
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(va, size):
        assert text["address"] <= va and va + size <= text["address"] + text["size"]
        return image[va-4096:va-4096+size]


    def verify(va, name, fields, size, raw):
        src, rel, cfi = found[name]
        f = fdes[va]
        assert f["end"] == va + size and f["lsda"] is None
        linked = frame(image, f["fde"])
        assert f["fde"] + 8 + word(linked, 8) == va
        assert f["fde"] + 4 - word(linked, 4) == f["cie"]
        assert word(linked, 12) == size and linked[16] == 0
        assert cfi[12:] == linked[12:]
        target = read(va, size)
        placed = place(va, src, rel, fields, target)
        metrics = compare(src, target, rel)
        assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == raw
        return dict(start=va, end=va+size, source_offset=0, file_offset=va-4096,
                    symbol=name, placements=fields, fde=f, source_fde=cfi.hex(), target_fde=linked.hex(),
                    source_body_sha256=sha(src), target_body_sha256=sha(target), target_hex=target.hex(),
                    placed_sha256=placed, relocations=rel, **metrics)

    record = verify(VA, "convert", FIELDS, 790, 741)
    support = verify(DEC, helper, BASE_FIELDS, 1453, 1435)
    support["source_hex"] = found[helper][0].hex()
    assert read(VA+790, 10) == b"\xcc"*10
    twins = [v for v, g in fdes.items() if g["end"]-v == 790
             and compare(body, read(v, 790), rows)["relocation_qualified"]]
    assert twins == [VA]
    assert image[0x4553C0:0x4553D0] == bytes(16)
    locations = {0x64768D8: (19,119,33), 0x6476678: (19,590,25), 0x6476A30: (19,1055,9),
                 0x64C10A0: (65,2190,13), 0x64C10B8: (65,2150,13), 0x64C10D0: (65,2173,17)}
    expect = {0x64E80C0: VA, 0x64E6468: 0x421E9D0, 0x64DF830: 0x1680C10,
              0x64DF620: 0x1680CBF, 0x64DF848: 0x1681E40, 0x64DF520: 0x1681DA0}
    for loc, fields in locations.items():
        assert struct.unpack_from("<QII", image, loc-8192+8) == fields
        expect[loc] = 0x432B6F if fields[0] == 19 else 0x434F2B
    assert image[0x432B6F:0x432B6F+19] == b"l1/src/spot_meta.rs"
    assert image[0x434F2B:0x434F2B+65].endswith(b"rust_decimal/src/decimal.rs")
    rela = secs[".rela.dyn"]
    got = {p:a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
           if k == 8 and p in expect}
    assert got == expect
    assert fdes[0x421E9D0]["end"] == 0x421ECB4
    drops = {}
    for addr, table in [(0x42320D0, 0x7C7828), (0x3D57B80, 0x7BCA70)]:
        head = read(addr, 45)
        assert fdes[addr]["end"] == addr+842
        assert head[:32].hex() == "41574156530fb7073def0000007f2c83c0c33d9b0000000f879d010000488d0d"
        assert head[36:].hex() == "486304814801c8ffe0" and addr+36+word(head,32) == table
        edges = {tag: table+word(image, table+4*(tag-61)) for tag in (61,172,173,176)}
        assert edges[61] == addr+0xc5
        assert all(edges[tag] == addr+0x1ba for tag in (172,173,176))
        ret = read(addr+0x1ba,6)
        assert ret.hex() == "5b415e415fc3"
        drops[hex(addr)] = dict(table=table, head=head.hex(), edges=edges, epilogue=ret.hex())
    callers = {}
    for start, addr, slot in [(0x2D21C80,0x2D22214,304),(0x58DD1E0,0x58DD784,320),(0x58DDBC0,0x58DE164,320)]:
        assert start <= addr-23 < addr+30 <= fdes[start]["end"]
        call = read(addr, 6)
        assert call[:2] == b"\xff\x15" and addr+6+word(call, 2) == 0x64E80C0
        assert read(addr-23,8) == bytes.fromhex("488dbc24")+struct.pack("<I",slot)
        assert read(addr-10,10).hex() == "4889de4889ea660f28c1"
        assert read(addr+6,10) == bytes.fromhex("6681bc24")+struct.pack("<IH",slot,418)
        assert read(addr+22,8) == bytes.fromhex("4c8bac24")+struct.pack("<I",slot+8)
        callers[hex(addr)] = dict(fde=start, context=read(addr-23,53).hex())

    target = read(VA,790)
    offsets = [0x33,0xe2,0x17d,0x1a8,0x1ac,0x1bb,0x1d3,0x1e5,0x1fc,0x2e5] + [r["offset"] for r in rows]
    for off in offsets:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            place(VA, body, rows, FIELDS, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    record.update(masked_matches=twins, support=support, got=got, locations=locations,
                  callers=callers, drops=drops, corruptions=offsets)
    data = dict(target_sha256=DIGEST, records=[record])
    for file, payload in [("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, sha(payload))
    print("RE-004 #115", DIGEST, "0x3c476a0 741/790 raw, 790 placed, 13 fields")
    print("CFI, 3 callers, 2 drop tables, 23 mutations, unique match PASS")
    print("support only 0x5c43c60 1435/1453 raw, 1453 placed")


if __name__ == "__main__":
    main()
