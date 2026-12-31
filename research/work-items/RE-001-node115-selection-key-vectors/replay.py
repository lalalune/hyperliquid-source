"""Disambiguate two selection-key Vec collectors by rebuilding their complete try_fold callees."""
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
CASES = {
    0x5b73840: (0x3f7c80, 0x5441060, 0x3a89a8, 80, 56, 0x5347ce0),
    0x5b9c710: (0x3fa4b8, 0x543f990, 0x3a88a8, 56, 32, 0x5345600),
}
LABELS = {a: f"alloc Vec::from_iter selection keys via {v[3]}-byte row try_fold" for a, v in CASES.items()}
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
RESUME, RESERVE = 0x63f0a50, 0x5963a10


def helper_fields(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    rel = obj.get_section_by_name(".rela" + sec.name)
    syms = obj.get_section(rel["sh_link"])
    fields = []
    plan = [(9, "resolve", 0x64e5b38), (4, "drop_in_place$LT$probe..Error", 0x5630000),
            (4, "_Unwind_Resume", RESUME)]
    for r, (kind, part, dest) in zip(rel.iter_relocations(), plan, strict=True):
        name = syms.get_symbol(r["r_info_sym"]).name
        assert part in name and kind == r["r_info_type"] and r["r_addend"] == -4
        fields.append(dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest))
    return fields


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
    defs = {s.name: (o, s) for o, s in symbols(out, "probe.probe.*.rcgu.o")}
    candidates = {}
    for name, (obj, sym) in defs.items():
        if "SpecFromIter" not in name or "9from_iter" not in name:
            continue
        if sym["st_size"] != 376:
            continue
        sec = obj.get_section(sym["st_shndx"])
        rel = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rel["sh_link"])
        child = syms.get_symbol(next(rel.iter_relocations())["r_info_sym"]).name
        assert "8try_fold" in child
        co, cs = defs[child]
        helper = co.get_section(cs["st_shndx"]).data()
        assert len(helper) == cs["st_size"] == 444 and cs["st_value"] == 0
        assert child not in candidates
        candidates[child] = (obj, sym, helper, helper_fields(co, cs),
                             co.get_section_by_name(".gcc_except_table." + cs.name).data())
    assert len(candidates) == 8 and links[0x64e5b38] == 0x46aac00
    assert all(pc in fdes for pc in (0x5630000, 0x46aac00, RESERVE))
    rows, blob = [], b""
    for a, (lsda, fold, fold_lsda, stride, asset, parent) in CASES.items():
        fde = fdes[a]
        end = fde["end"]
        assert fde["section"] == ".text" and fde["lsda"] == lsda and ledger[a] == end == a+376
        assert fdes[parent]["end"] == parent+244
        call = parent + 39
        ins, = [i for i in prior.insns(read(parent, 244), parent) if i.address == call]
        assert ins.mnemonic == "call" and prior.target(ins) == a
        assert fdes[fold]["end"] == fold+444 and fdes[fold]["lsda"] == fold_lsda
        target_fold = read(fold, 444)
        ops = {i.address: i for i in prior.insns(target_fold, 0)}
        assert ops[26].operands[1].mem.disp == stride and ops[33].operands[1].mem.disp == asset
        matches = []
        for child, (obj, sym, helper, hf, ht) in candidates.items():
            assert len(ht) == 24
            try:
                metrics = check(fold, helper, hf, ht, target_fold, read(fold_lsda, len(ht)))
            except AssertionError:
                continue
            matches.append((child, obj, sym, helper, hf, ht, metrics))
        (child, obj, sym, helper, hf, ht, helper_metrics), = matches
        print(hex(a), "caller", hex(parent), "fold", hex(fold), stride, asset, "one of eight", helper_metrics, flush=True)
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a
        table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        assert len(table) == 20
        rels = obj.get_section_by_name(".rela"+sec.name)
        syms = obj.get_section(rels["sh_link"])
        fields = []
        targets = [fold, 0x64df480, fold, RESERVE, 0x64df498, 0x64df4a0, RESUME]
        for r, dest in zip(rels.iter_relocations(), targets, strict=True):
            name = syms.get_symbol(r["r_info_sym"]).name
            kind = 9 if dest in GOT else 4
            assert r["r_info_type"] == kind and r["r_addend"] == -4
            if dest == fold:
                assert name == child
            elif dest in GOT:
                assert GOT[dest][0] in name
            elif dest == RESERVE:
                assert "do_reserve_and_handle" in name
            else:
                assert name == "_Unwind_Resume"
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                assert links[dest] == GOT[dest][1]
                field["relative_addend"] = GOT[dest][1]
            fields.append(field)
        native = read(a, end-a)
        exception = read(lsda, len(table)) if lsda else b""
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", len(table), flush=True)
        cases = [(0, "instruction"), (None, "extent")] + [(-1, "exception table")] * bool(lsda)
        cases.extend((r["offset"], "destination") for r in fields)
        for pos, reason in cases:
            bad, tmp = bytearray(native), bytearray(exception)
            if pos is None:
                bad.pop()
            elif pos == -1:
                tmp[4] ^= 1
            else:
                bad[pos] ^= 1
            try:
                check(a, raw, fields, table, bad, tmp)
            except AssertionError as e:
                assert str(e) == reason
            else:
                raise AssertionError("accepted corruption")
        print("rejected", len(cases), "mutations", flush=True)
        rows.append(dict(start=a, end=end, fde=fde["fde"], source_offset=len(blob), symbol=sym.name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields, lsda_va=lsda, lsda=table.hex(), caller=parent, call=call,
                         fold=fold, stride=stride, asset=asset, fold_symbol=child,
                         helper_sha256=sha(helper), target_helper_sha256=sha(target_fold),
                         helper_relocations=hf, helper_lsda=ht.hex(), helper_lsda_va=fold_lsda,
                         helper_comparison=helper_metrics))
        blob += raw
    left, right = rows
    assert left["symbol"] != right["symbol"] and left["fold_symbol"] != right["fold_symbol"]
    assert left["source_body_sha256"] == right["source_body_sha256"]
    for row, other in [(left, right), (right, left)]:
        a = row["start"]
        try:
            check(a, blob[:376], other["relocations"], bytes.fromhex(row["lsda"]),
                  read(a, 376), read(row["lsda_va"], 20))
        except AssertionError as error:
            assert str(error) == "destination"
        else:
            raise AssertionError("accepted exchanged fold edges")
    print("two distinct symbols, both swapped assignments rejected", flush=True)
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
        w = dict(id=f"node115-selection-key-vectors-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO asset key try_fold probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, set caller, unique rebuilt try_fold and LSDA, equal-size compiler symbol",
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
