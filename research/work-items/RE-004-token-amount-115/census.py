"""Static #115 token amount selection."""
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
VA = 0x54E5DA0
WINDOW_PREFIX = "node115-re004-token-amount-"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "54e5da0", "component": "assets", "target": "node115",
        "label": "Token amounts with separate HYPE component (0x54e5da0)",
        "start": VA, "end": VA + 487, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": 487, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE, Rust STT_FUNC and corresponding CFI",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("amount.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not any(
                        s in sym.name for s in ("7combine", "10token_name", "7side_of")):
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
                if "7combine" not in sym.name:
                    yield sym.name, section.data(), rows, None, None
                    continue
                pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                eh = e.get_section_by_name(".eh_frame").data()
                at = pc["r_offset"] - 8
                lsda = e.get_section_by_name(".gcc_except_table." + sym.name).data()
                yield sym.name, section.data(), rows, frame(eh, at), lsda


FREE = 0x64DF4A0
CALLS = [
    (0x71, 9, "10token_name", 0x64E5050),
    (0xce, 9, "bcmp", 0x64DF9F8),
    (0x10f, 9, "_rjem_sdallocx", FREE),
    (0x172, 9, "_rjem_sdallocx", FREE),
    (0x195, 9, "_rjem_sdallocx", FREE),
    (0x1bb, 4, "_Unwind_Resume", 0x63F0A50),
    (0x1c7, 9, "_rjem_sdallocx", FREE),
    (0x1db, 9, "_rjem_sdallocx", FREE),
    (0x1e3, 4, "_Unwind_Resume", 0x63F0A50),
]


def place(body, rows, target):
    assert len(body) == len(target) == 487 and len(rows) == len(CALLS)
    placed = bytearray(body)
    for r, (off, kind, part, dst) in zip(rows, CALLS):
        assert part in r["symbol"]
        assert (r["offset"], r["kind"], r["addend"], r["width"]) == (off, kind, -4, 4)
        opcode = b"\xe8" if kind == 4 else b"\xff\x25" if off == 0x195 else b"\xff\x15"
        assert body[off-len(opcode):off] == opcode
        assert word(body, off) == 0
        struct.pack_into("<i", placed, off, dst - VA - off - 4)
    assert placed == target
    return sha(placed)


def main():
    found = {n: rest for n, *rest in symbols(Path(sys.argv[1]))}
    name, = [n for n in found if "7combine" in n]
    body, rows, obj, lsda = found[name]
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
    assert f["end"] == VA+487 and f["next_index_upper_bound"] == VA+496 and read(VA+487, 9) == b"\xcc"*9
    linked = frame(image, f["fde"])
    assert f["fde"]+8+word(linked, 8) == VA and word(linked, 12) == 487
    assert f["fde"]+4-word(linked, 4) == f["cie"]
    assert linked[16] == 4 and obj[12:17] == linked[12:17] and obj[21:] == linked[21:]
    assert f["fde"]+17+word(linked, 17) == f["lsda"]
    assert lsda.hex() == "ffff010b562aa403008001e702000000"
    assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
    target = read(VA, 487)
    placed = place(body, rows, target)
    metrics = compare(body, target, rows)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 460
    twins = [v for v, g in fdes.items() if g["end"]-v == 487 and read(v, 44) == body[:44]
             and compare(body, read(v, 487), rows)["relocation_qualified"]]
    print("same-sized masked matches", [hex(v) for v in twins])
    assert twins == [0x2BFCED0, VA]
    for v in twins:
        for off, _, _, dst in CALLS:
            assert v+off+4+word(read(v, 487), off) == dst
    rela = secs[".rela.dyn"]
    got = {p:a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
           if k == 8 and p in (0x64E5050, FREE, 0x64E5A60)}
    assert got == {0x64E5050:0x421B2E0, FREE:0x635DE30, 0x64E5A60:0x3C087B0}
    callers = {}
    for addr in (0x54E798A, 0x54EAA8A):
        call = read(addr, 5)
        assert call[0] == 0xe8 and addr+5+word(call, 1) == VA
        callers[hex(addr)] = read(addr-52, 57).hex()
    first, second = callers.values()
    assert first[:-10] == second[:-10]
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        e = ELFFile(stream)
        plt = e.get_section_by_name(".plt")
        stub = plt.data()[0x63F0A50-plt["sh_addr"]:][:6]
        assert stub[:2] == b"\xff\x25" and 0x63F0A56+word(stub, 2) == 0x64EE178
        jump, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert jump["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
        cmp_slot, = [r for r in e.get_section_by_name(".rela.dyn").iter_relocations()
                     if r["r_offset"] == 0x64DF9F8]
        assert cmp_slot["r_info_type"] == 6
        assert e.get_section_by_name(".dynsym").get_symbol(cmp_slot["r_info_sym"]).name == "bcmp"
    support = {}
    helper = rows[0]["symbol"]
    side, = [r["symbol"] for r in found[helper][1] if "7side_of" in r["symbol"]]
    for symbol, va in [(helper, 0x421B2E0), (side, 0x3C087B0)]:
        code, fields = found[symbol][:2]
        other = read(va, fdes[va]["end"]-va)
        result = dict(source_hex=code.hex(), target_hex=other.hex(), fields=fields,
                      source_length=len(code), target_length=len(other), fde=fdes[va])
        if len(code) == len(other):
            result.update(compare(code, other, fields))
        support[hex(va)] = result
        print(hex(va), len(code), len(other), "non-relocation differences",
              len(result["non_relocation_difference_offsets"]) if len(code) == len(other) else "unequal extents")
    assert read(0x421B300, 2) == b"\xff\x15"
    assert 0x421B306 + word(read(0x421B302, 4), 0) == 0x64E5A60
    assert image[0x430B45:0x430B49] == b"\x01+\xc0\x00"
    for off in [0x1b, 0x26, 0xad, 0x13b, 0x193] + [r["offset"] for r in rows]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            place(body, rows, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    record = dict(start=VA, end=VA+487, source_offset=0, file_offset=VA-4096,
                  symbol=name, fde=f, source_fde=obj.hex(), target_fde=linked.hex(),
                  lsda=lsda.hex(), source_body_sha256=sha(body), target_body_sha256=sha(target),
                  target_hex=target.hex(), placed_sha256=placed, relocations=rows,
                  support=support, masked_matches=twins, got=got, callers=callers, **metrics)
    data = dict(target_sha256=DIGEST, records=[record])
    for file, payload in [("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, sha(payload))
    print("RE-004 #115", DIGEST, "0x54e5da0", metrics["raw_equal_bytes"], "/487 raw, 487 placed")
    print("CFI, LSDA, 2 direct callers, twin destinations, 14 mutations PASS")


if __name__ == "__main__":
    main()
