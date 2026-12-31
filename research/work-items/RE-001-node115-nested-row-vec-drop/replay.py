"""Rebuild two complete nested-map Vec drop functions from node #115."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
FREE, TREE, RESUME, PANIC = 0x64df4a0, 0x51e11e0, 0x63f0a50, 0x64df4c0
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), PANIC: ("panic_in_cleanup", 0x1680cab)}
CASES = [(0x5b4e320, 0x3f641c, 0x5976790, 0x4db1680, 0x5b18280, "Left"),
         (0x5b507f0, 0x3f6bdc, 0x5972950, 0x4db45f0, 0x5b172b0, "Right")]


def symbols(out, pattern, folder="obj"):
    for path in (out / folder).glob(pattern):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                yield obj, s


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA, flush=True)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with Path("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    plt = elf.get_section_by_name(".rela.plt")
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    assert [elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]

    def fields_for(obj, sec, targets):
        rel = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rel["sh_link"])
        result = []
        for r, dest in zip(rel.iter_relocations(), targets, strict=True):
            name = syms.get_symbol(r["r_info_sym"]).name
            kind = r["r_info_type"]
            assert r["r_addend"] == -4 and kind == (9 if dest in GOT else 4)
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                token, addr = GOT[dest]
                assert token in name and links[dest] == addr
                field["relative_addend"] = addr
            elif dest == TREE:
                assert "10dying_next" in name
            elif dest == RESUME:
                assert name == "_Unwind_Resume"
            else:
                assert "drop_in_place" in name and "L1Map" in name and "$LP$" in name
            result.append(field)
        return result

    defs = {}
    for obj, sym in symbols(out, "dropvec.dropvec.*.rcgu.o"):
        if sym["st_size"] in (171, 938, 308):
            sec = obj.get_section(sym["st_shndx"])
            assert sym["st_value"] == 0 and sym["st_size"] == len(sec.data())
            defs[sym.name] = (obj, sec)
    prior_tree = HERE.parent / "RE-002-node115-wave20-mono-link" / "linked-code.bin"
    helper = read(TREE, fdes[TREE]["end"]-TREE)
    assert len(helper) == 938 and prior_tree.read_bytes()[301144:302082] == helper
    print("linked iterator", hex(TREE), sha(helper), flush=True)
    assert read(0x45a0ec, 4) == b"User"
    rows, blob = [], b""
    for a, lsda, parent, constructor, pair, tag in CASES:
        fde = fdes[a]
        assert fde["section"] == ".text" and fde["lsda"] == lsda and ledger[a] == fde["end"] == a+308
        assert fdes[parent]["end"] == parent+976
        edges = [(parent+0xc8, 0x45a0ec), (parent+0xcf, 0x479cce0),
                 (parent+0x256, constructor), (parent+0x31c, a)]
        for owner, site, dest in [(parent, x, y) for x, y in edges] + [(constructor, constructor+0x8b, a)]:
            ops = prior.insns(read(owner, fdes[owner]["end"]-owner), owner)
            op, = [ins for ins in ops if ins.address == site]
            assert op.mnemonic == ("lea" if dest == 0x45a0ec else "call") and prior.target(op) == dest
        targets = [FREE, TREE, pair, RESUME, PANIC]
        candidates = []
        for name, (obj, sec) in defs.items():
            if "alloc..vec..Vec" not in name or "4drop" not in name or len(sec.data()) != 308:
                continue
            fields = fields_for(obj, sec, targets)
            if "dropvec.."+tag in fields[2]["symbol"]:
                candidates.append((name, obj, sec, fields))
        (name, obj, sec, fields), = candidates
        raw = sec.data()
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 28
        native, exception = read(a, 308), read(lsda, len(table))
        metrics = check(a, raw, fields, table, native, exception)
        co, cs = defs[fields[2]["symbol"]]
        sub = fields_for(co, cs, [FREE, TREE])
        assert sub[1]["symbol"] == fields[1]["symbol"]
        assert fdes[pair]["end"] == pair+171 and not fdes[pair]["lsda"]
        pair_comparison = check(pair, cs.data(), sub, b"", read(pair, 171), b"")
        tree = defs[fields[1]["symbol"]][1].data()
        assert len(tree) == len(helper) and tree != helper
        print(hex(parent), hex(constructor), "->", hex(a), hex(a+308), sha(raw), metrics, flush=True)
        print(tag, hex(pair), pair_comparison, "local iterator differs", sha(tree), flush=True)
        for i in range(337):
            bad, exc = bytearray(native), bytearray(exception)
            if i < 308:
                bad[i] ^= 1
            elif i == 308:
                bad.pop()
            else:
                exc[i-309] ^= 1
            try:
                check(a, raw, fields, table, bad, exc)
            except AssertionError as e:
                assert str(e) in ("instruction", "destination", "extent", "exception table")
            else:
                raise AssertionError("accepted corruption")
        rows.append(dict(start=a, end=a+308, fde=fde["fde"], source_offset=len(blob), symbol=name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields, lsda_va=lsda, lsda=table.hex(), parent=parent, edges=edges,
                         constructor_call=constructor+0x8b, pair=pair, pair_comparison=pair_comparison,
                         pair_fields=sub, local_pair_sha256=sha(cs.data()), local_tree_sha256=sha(tree),
                         target_tree_sha256=sha(helper)))
        blob += raw
    assert blob[:308] == blob[308:] and rows[0]["symbol"] != rows[1]["symbol"]
    for row, other in (rows, rows[::-1]):
        a = row["start"]
        try:
            check(a, blob[:308], other["relocations"], table, read(a, 308), read(row["lsda_va"], 28))
        except AssertionError as e:
            assert str(e) == "destination"
        else:
            raise AssertionError("accepted cross-binding")
    print("674 mutations and both cross-bindings rejected", flush=True)
    return blob, dict(target_sha256=prior.SHA, records=rows)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and DOC.read_bytes() == record
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-nested-row-vec-drop-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec drop of 56-byte rows with nested L1Map ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO nested L1Map vector probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, reader and constructor call sites, tuple drop and LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
