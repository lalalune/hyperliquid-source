"""Check both length comparisons and the two error cleanup sites of the row collector."""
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
START, DROP = 0x5b9ebf0, 0x5630000
PARENTS = (0x55bef10, 0x55c0010)
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
RESUME, RESERVE = 0x63f0a50, 0x5963a10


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
    def candidate(folder):
        defs = {s.name: (o, s) for o, s in symbols(out, "rows.rows.*.rcgu.o", folder)}
        (obj, sym), = [pair for name, pair in defs.items()
                       if "SpecFromIter" in name and "9from_iter" in name]
        return obj, sym, defs

    obj, sym, defs = candidate("exact")
    a = START
    fde = fdes[a]
    end, lsda = fde["end"], fde["lsda"]
    assert fde["section"] == ".text" and lsda == 0x3fa70c and ledger[a] == end == a+402
    callers = []
    for parent in PARENTS:
        assert fdes[parent]["end"] == parent + 0x10f8
        ops = {i.address: i for i in prior.insns(read(parent, 0x10f8), parent)}
        site = parent + 0x848
        assert ops[site].mnemonic == "call" and prior.target(ops[site]) == a
        assert ops[site+20].mnemonic == "cmp" and ops[site+20].op_str == "ebp, 0x1a2"
        callers.append(site)
    assert fdes[DROP]["end"] == DROP + 842 and fdes[RESERVE]["end"] == RESERVE + 142
    drop_ops = {i.address: i for i in prior.insns(read(DROP, 842), DROP)}
    for pc, op in [(0x5630008, "eax, 0xef"), (0x563003b, "eax, 0x15f"), (0x5630047, "eax, 0x19")]:
        assert drop_ops[pc].mnemonic == "cmp" and drop_ops[pc].op_str == op
    assert drop_ops[0x5630042].op_str == "eax, 0xffffff10"
    assert prior.target(drop_ops[0x563004a]) == 0x56301ba
    assert drop_ops[0x56301bf].mnemonic == "ret"
    print(hex(a), "call sites", [hex(c) for c in callers], "drop", hex(DROP), flush=True)
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a
    table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
    assert len(table) == 28
    rels = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    targets = [DROP, 0x64df480, RESERVE, DROP, 0x64df498, RESUME, 0x64df4a0, RESUME]
    for r, dest in zip(rels.iter_relocations(), targets, strict=True):
        name = syms.get_symbol(r["r_info_sym"]).name
        kind = 9 if dest in GOT else 4
        assert r["r_info_type"] == kind and r["r_addend"] == -4
        if dest == DROP:
            assert "drop_in_place$LT$rows..Error" in name
            assert defs[name][1]["st_size"] == 233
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
    assert fields[0]["symbol"] == fields[3]["symbol"]
    print("stand-in error drop 233 vs 842, excluded", flush=True)
    other, control, _ = candidate("control")
    bad = other.get_section(control["st_shndx"]).data()
    assert len(bad) == len(raw) == control["st_size"]
    diff = [i for i, (x, y) in enumerate(zip(raw, bad)) if x != y]
    assert diff == [37, 201]
    for pos in diff:
        assert struct.unpack_from("<I", native, pos)[0] == 10001
        assert struct.unpack_from("<I", bad, pos)[0] == 10000
    for n in (9999, 10000, 10001, 2**64-1):
        assert (n < 10001) == (n <= 10000)
        print(n, "target continues", n < 10001, "control continues", n < 10000, flush=True)
    try:
        check(a, bad, fields, table, native, exception)
    except AssertionError as error:
        assert str(error) == "instruction"
    else:
        raise AssertionError("accepted lower limit")
    print("lower limit rejected", [hex(i) for i in diff], sha(bad), flush=True)
    rows = [dict(start=a, end=end, fde=fde["fde"], source_offset=0, symbol=sym.name,
                 target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                 relocations=fields, lsda_va=lsda, lsda=table.hex(), parents=PARENTS, calls=callers,
                 error_drop=DROP, target_drop_sha256=sha(read(DROP, 842)),
                 local_drop_size=233, target_drop_size=842,
                 control_symbol=control.name, control_sha256=sha(bad), control_diff=diff)]
    return raw, dict(target_sha256=prior.SHA, records=rows)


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
        w = dict(id=f"node115-bounded-row-collect-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec::from_iter Result collector over 32-byte rows with count limit 10000 ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO bounded row Result probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, two callers, tag and count controls and LSDA, equal-size compiler symbol",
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
