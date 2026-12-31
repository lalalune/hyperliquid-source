"""RE-004, Linux x86-64 #115. Token-specific filter_map collector."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("address", HERE.parent / "RE-004-token-address-115/census.py")
address = importlib.util.module_from_spec(spec)
spec.loader.exec_module(address)
sha, word, frame = address.sha, address.word, address.frame
VA, SIZE = 0x3DCE6B0, 566
WINDOW_PREFIX = "node115-re004-token-collect-"
SLOTS = {0x64DF480: 0x6355830, 0x64DF830: 0x1680C10, 0x64DF498: 0x141E264,
         0x64DF4A0: 0x635DE30, 0x64768D8: 0x432B6F}
# Offset of the displacement, ELF relocation type, name fragment, linked VA.
REFS = [(156, 9, "_rjem_malloc", 0x64DF480),
        (365, 4, "do_reserve_and_handle", 0x43BD910),
        (481, 2, "anon.", 0x64768D8), (487, 9, "unwrap_failed", 0x64DF830),
        (494, 2, "anon.", 0x64768D8), (500, 9, "unwrap_failed", 0x64DF830),
        (518, 9, "handle_error", 0x64DF498), (554, 9, "_rjem_sdallocx", 0x64DF4A0),
        (562, 4, "_Unwind_Resume", 0x63F0A50)]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "3dce6b0", "component": "assets", "target": "node115",
        "label": "Collect optional addresses and original token indices from spot metadata (0x3dce6b0)",
        "start": VA, "end": VA + SIZE, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": SIZE, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE and ThinLTO STT_FUNC with corresponding CFI and LSDA",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def place(body, fields, target):
    assert len(body) == len(target) == SIZE and len(fields) == len(REFS)
    assert fields[2]["symbol"] == fields[4]["symbol"]
    placed = bytearray(body)
    for field, (off, kind, name, dest) in zip(fields, REFS):
        assert name in field["symbol"]
        assert (field["offset"], field["width"], field["kind"], field["addend"]) == (off, 4, kind, -4)
        opcode = {2: b"\x48\x8d\x3d", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        assert body[off-len(opcode):off] == opcode and word(body, off) == 0
        struct.pack_into("<i", placed, off, dest - VA - off - 4)
    assert placed == target
    return sha(placed)


def objects(directory, name, fields):
    wanted = {name, fields[1]["symbol"], fields[2]["symbol"]}
    found = {}
    for path in directory.glob("address.*rcgu.o"):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for s in table.iter_symbols():
                if s.name not in wanted or not s["st_size"]:
                    continue
                idx = s["st_shndx"]
                section = e.get_section(idx)
                assert s["st_value"] == 0 and section.data_size == s["st_size"]
                assert s.name not in found
                found[s.name] = section.data()
                if s.name == name:
                    rel = e.get_section_by_name(".rela.eh_frame")
                    pc, = [r for r in rel.iter_relocations()
                           if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                    assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                    eh = e.get_section_by_name(".eh_frame").data()
                    off = pc["r_offset"] - 8
                    cie = frame(eh, off + 4 - word(eh, off + 4))
                    fde = frame(eh, off)
                    lsda = e.get_section_by_name(".gcc_except_table." + name).data()
                elif s.name == fields[1]["symbol"]:
                    reserve = []
                    for r in e.get_section_by_name(".rela" + section.name).iter_relocations():
                        reserve.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                            addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name))
    assert found.keys() == wanted
    return found, cie, fde, lsda, reserve


def main(directory):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == address.DIGEST
    secs = {s["name"]: s for s in address.sections(image)}
    assert [secs[n]["address"] - secs[n]["offset"] for n in
            (".text", ".rodata", ".data.rel.ro", ".eh_frame")] == [4096, 0, 8192, 0]
    fdes = {f["start"]: f for f in address.fde_extents(image)[1] if f["section"] == ".text"}
    f = fdes[VA]
    assert f["end"] == VA + SIZE
    off = VA - 4096
    target = image[off:off+SIZE]
    assert image[off+SIZE:off+SIZE+10] == b"\xcc" * 10
    defs = {n: (code, rows) for n, code, rows, _, _ in address.symbols(directory)}
    root, = [n for n in defs if "10by_address" in n]
    name = defs[root][1][0]["symbol"]
    assert "spec_from_iter" in name
    call = 0x3C4AE5B
    caller = image[call-4096:call-4096+5]
    assert caller[0] == 0xe8 and call+5+word(caller, 1) == VA
    body, fields = defs[name]
    placed = place(body, fields, target)
    found, cie, obj, lsda, reserve = objects(directory, name, fields)
    assert body == found[name]
    linked = frame(image, f["fde"])
    linked_cie = frame(image, f["cie"])
    assert cie[:19] == linked_cie[:19] and cie[23:] == linked_cie[23:]
    assert f["fde"]+4-word(linked, 4) == f["cie"] and f["fde"]+8+word(linked, 8) == VA
    assert word(linked, 12) == SIZE and linked[16] == 4
    assert obj[12:17] == linked[12:17] and obj[21:] == linked[21:]
    assert f["fde"]+17+word(linked, 17) == f["lsda"]
    assert len(lsda) == 28 and image[f["lsda"]:f["lsda"]+28] == lsda
    rela = secs[".rela.dyn"]
    slots = {p: a for p, k, a in struct.iter_unpack("<QQq", image[rela["offset"]:rela["offset"]+rela["size"]])
             if k == 8 and p in SLOTS}
    assert slots == SLOTS
    location = image[0x64768D8-8192:0x64768D8-8192+24]
    assert struct.unpack_from("<QII", location, 8) == (19, 119, 33)
    assert image[0x432B6F:0x432B6F+19] == b"l1/src/spot_meta.rs"
    assert found[fields[2]["symbol"]][8:] != location[8:]
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        e = ELFFile(stream)
        plt = e.get_section_by_name(".plt")
        stub = plt.data()[0x63F0A50-plt["sh_addr"]:][:6]
        assert stub[:2] == b"\xff\x25" and 0x63F0A56+word(stub, 2) == 0x64EE178
        jump, = [r for r in e.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64EE178]
        assert jump["r_info_type"] == 7 and e.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    code = found[fields[1]["symbol"]]
    other = image[0x43BD910-4096:fdes[0x43BD910]["end"]-4096]
    support = address.compare(code, other, reserve)
    assert support["relocation_qualified"]
    support.update(source_hex=code.hex(), target_hex=other.hex(), fields=reserve,
                   fde=fdes[0x43BD910], destinations=[hex(0x43BD910+r["offset"]+4+word(other, r["offset"])) for r in reserve])
    assert support["destinations"] == ["0x64df498", "0x43bd550", "0x64df498"]
    assert all(part in field["symbol"] for part, field in
               zip(("handle_error", "finish_grow", "handle_error"), reserve))
    metrics = address.compare(body, target, fields)
    assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 531
    twins = [v for v, g in fdes.items() if g["end"]-v == SIZE
             and address.compare(body, image[v-4096:v-4096+SIZE], fields)["relocation_qualified"]]
    assert twins == [VA]
    # Token stride, tag offset and mask, initial allocation, reserve branch,
    # row size and trailing field offset. All seven are outside relocations.
    checks = {0x28: 0x58, 0x2e: 0x2c, 0x50: 1, 0x96: 160, 0x154: 0x75, 0x162: 40, 0x1a0: 32}
    assert all(target[k] == v for k, v in checks.items())
    mutations = list(checks) + [r["offset"] for r in fields]
    for offset in mutations:
        bad = bytearray(target)
        bad[offset] ^= 1
        try:
            place(body, fields, bad)
        except AssertionError:
            continue
        raise AssertionError(offset)
    record = dict(start=VA, end=VA+SIZE, file_offset=off, source_offset=0, symbol=name,
                  fde=f, source_fde=obj.hex(), target_fde=linked.hex(), source_cie=cie.hex(),
                  target_cie=linked_cie.hex(), lsda=lsda.hex(), source_body_sha256=sha(body),
                  target_body_sha256=sha(target), target_hex=target.hex(), placed_sha256=placed,
                  relocations=fields, references=REFS, slots=slots, caller={hex(call): caller.hex()},
                  source_location=found[fields[2]["symbol"]].hex(), target_location=location.hex(),
                  reserve=support, masked_matches=twins, mutation_offsets=mutations, **metrics)
    data = dict(target_sha256=address.DIGEST, records=[record])
    for file, payload in [("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, sha(payload))
    print("RE-004 #115", address.DIGEST, "0x3dce6b0 531/566 raw, 566 placed")
    print("reserve", support["raw_equal_bytes"], "/", len(code), support["destinations"])
    print("CFI, LSDA, unique masked FDE, 16 mutations PASS")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
