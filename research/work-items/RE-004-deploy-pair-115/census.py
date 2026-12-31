"""Static #115 deployment pair validation."""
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
VA = 0x5B71B80
WINDOW_PREFIX = "node115-re004-deploy-pair-"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "5b71b80", "component": "assets", "target": "node115",
        "label": "Validate token ids while collecting deployment pair (0x5b71b80)",
        "start": VA, "end": VA + 450, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": 450, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE, Rust STT_FUNC and corresponding CFI",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("deploy.deploy.*.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or (sym.name != "check" and ("9from_iter" not in sym.name or sym["st_size"] != 450)):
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



FIELDS = [
    (0x47, 9, "_rjem_malloc", 0x64df480),
    (0xd7, 4, "do_reserve_and_handle", 0x5963a10),
    (0xee, 4, "drop_in_place", 0x5630000),
    (0x126, 4, "drop_in_place", 0x5630000),
    (0x16c, 9, "handle_error", 0x64df498),
    (0x190, 4, "_Unwind_Resume", 0x63f0a50),
    (0x1a5, 4, "_Unwind_Resume", 0x63f0a50),
    (0x1b6, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x1be, 4, "_Unwind_Resume", 0x63f0a50),
]


def main():
    path = Path(sys.argv[1])
    found = {n: rest for n, *rest in symbols(path)}
    name, = found.keys() - {"check"}
    body, rows, obj, lsda = found[name]
    outer, calls, outer_obj, outer_lsda = found["check"]
    assert sum(r["symbol"] == name for r in calls) == 1 and rows[2]["symbol"] == rows[3]["symbol"]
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

    linked = check_frame(VA, 450, obj, 14)
    f = fdes[VA]
    assert word(obj, 12) == len(body) == 450
    assert lsda.hex() == "ffff0118be011d940300ea0108ff0200a20208f00200aa0298010000"
    assert image[f["lsda"]:f["lsda"]+len(lsda)] == lsda
    target = read(VA, 450)
    expected = [(*row, -4) for row in FIELDS]
    placed = place(VA, body, rows, expected, target)
    metrics = compare(body, target, rows)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 420
    twins = [v for v, g in fdes.items() if g["end"] - v == 450
             and compare(body, read(v, 450), rows)["relocation_qualified"]]
    assert twins == [0x2358cb0, VA]
    twin = read(twins[0], 450)
    twin_destinations = [twins[0]+off+4+word(twin, off) for off, *_ in FIELDS]
    assert twin_destinations == [0x64df480, 0x231e050, 0x29ec3c0, 0x29ec3c0,
                                 0x64df498, 0x63f0a50, 0x63f0a50, 0x64df4a0, 0x63f0a50]
    for _, kind, _, dst in FIELDS:
        if kind == 4 and dst != 0x63f0a50:
            assert dst in fdes

    assert len(outer) == word(outer_obj, 12) == 905
    callers = {}
    for start, table, call in [(0x55cd180, 0x927990, 0x5439358),
                               (0x55cd510, 0x9279d0, 0x5439e88)]:
        fde = fdes[start]
        assert fde["end"] == start + 897
        code = read(start, 897)
        assert read(call, 1) == b"\xe8" and call+5+word(read(call, 5), 1) == start
        assert start+0x3e+word(code, 0x3a) == table
        jumps = [table+x-start for x in struct.unpack_from("<9i", image, table)]
        assert jumps == [0x177, 0x177, 0xa6, 0x47, 0x191, 0x4f, 0xb4, 0x47, 0xae]
        assert code[0x191:0x19a].hex() == "498d4424084983c418"
        for off, dst in [(0x9c,0x5aca420), (0x1ca,VA)]:
            assert code[off] == 0xe8 and start+off+5+word(code, off+1) == dst
        assert start+0x100+word(code, 0xfc) == 0x64e4ec8
        assert start+0x127+word(code, 0x123) == 0x92a2ef
        callers[start] = dict(fde=fde, call=call, jump_table=table, cases=jumps,
                              target_hex=code.hex(), target_sha256=sha(code))
    assert image[0x92a2ef:0x92a2ef+37] == b"action not allowed for outcome deploy"
    rela = secs[".rela.dyn"]
    expect = {0x64df480: 0x6355830, 0x64df498: 0x141e264,
              0x64df4a0: 0x635de30, 0x64e4ec8: 0x3c07600}
    got = {p:a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
           if k == 8 and p in expect}
    assert got == expect
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        e = ELFFile(stream)
        plt = e.get_section_by_name(".plt")
        stub = plt.data()[0x63F0A50-plt["sh_addr"]:][:6]
        assert stub[:2] == b"\xff\x25" and 0x63F0A56+word(stub, 2) == 0x64EE178
        jump, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert jump["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    mutations = [0, 0x2d, 0x35, 0xad, 0xb5, 0xf2, 0x12a] + [r["offset"] for r in rows]
    for off in mutations:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            place(VA, body, rows, expected, bad)
        except AssertionError:
            continue
        raise AssertionError(off)
    record = dict(start=VA, end=VA+450, source_offset=0, file_offset=VA-4096,
                  symbol=name, placements=expected, fde=f, source_fde=obj.hex(), target_fde=linked.hex(),
                  lsda=lsda.hex(), source_body_sha256=sha(body), target_body_sha256=sha(target),
                  target_hex=target.hex(), placed_sha256=placed, relocations=rows,
                  masked_matches=twins, twin_destinations=twin_destinations, got=got, mutations=mutations, **metrics)

    mismatch = dict(source_hex=outer.hex(), source_sha256=sha(outer), relocations=calls,
                    source_fde=outer_obj.hex(), source_lsda=outer_lsda.hex(), targets=callers)
    data = dict(target_sha256=DIGEST, records=[record], caller_extent_mismatch=mismatch)
    for file, payload in [("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload, file
        print(file, sha(payload))

    print("RE-004 #115", DIGEST, "0x5b71b80 420/450 raw, 450 placed")
    print("CFI, LSDA, one different-callee twin excluded, 16 mutations, two nine-way switches PASS")
    print("0x55cd180 and 0x55cd510 extent mismatch 905/897")


if __name__ == "__main__":
    main()
