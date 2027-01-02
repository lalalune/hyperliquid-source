"""Compare owned B-tree pair collection and the associated cleanup paths."""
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
    # end, LSDA, caller, call, value, dying_next, value drop, iterator drop, guard, Vec drop
    0x5b94eb0: (0x5b951d0, 0x3f9e1c, 0x4dcab10, 0x4dcabb3, "TextRow",
                0x51e9d40, 0x51c2f60, 0x5255300, 0x51bbdf0, 0x5b0a3c0),
    0x5b9d790: (0x5b9daa5, 0x3fa5d0, 0x4dcf140, 0x4dcf1f1, "SeriesRow",
                0x51e78c0, 0x51c7ce0, 0x5252b60, 0x51bee50, 0x5b11c50),
}
LABELS = {a: f"alloc Vec::from_iter consuming BTreeMap into {n}-byte pairs"
          for a, n in zip(CASES, [120, 112], strict=True)}
RESUME, RESERVE, PANIC = 0x63f0a50, 0x5963a10, 0x64df4c0
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30), PANIC: ("panic_in_cleanup", 0x1680cab)}


def operands(obj, sec, targets, links):
    rels = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    for r, (dest, token) in zip(rels.iter_relocations(), targets, strict=True):
        name = syms.get_symbol(r["r_info_sym"]).name
        kind = 9 if dest in GOT else 4
        if not (r["r_info_type"] == kind and r["r_addend"] == -4):
            raise AssertionError()
        if not (token in name):
            raise AssertionError((token, name))
        field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest)
        if dest in GOT:
            if not (GOT[dest][0] in name and links[dest] == GOT[dest][1]):
                raise AssertionError()
            field["relative_addend"] = GOT[dest][1]
        fields.append(field)
    return fields


def symbols(out, pattern, folder="obj"):
    for path in (out / folder).glob(pattern):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                yield obj, s


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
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
    if not ([elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    defs = {s.name: (o, s) for o, s in symbols(out, "pairs.pairs.*.rcgu.o")}
    candidates = {s["st_size"]: (o, s) for name, (o, s) in defs.items()
                  if "SpecFromIterNested" in name and "9from_iter" in name}
    if not (set(candidates) == {800, 789}):
        raise AssertionError()
    linked = Path("research/work-items/RE-002-node115-wave20-mono-link/linked-code.bin").read_bytes()
    rows, blob = [], b""
    for a, (end, lsda, parent, call, value, tree, drop, cleanup, guard, vector) in CASES.items():
        fde = fdes[a]
        if not (fde["section"] == ".text" and fde["lsda"] == lsda and ledger[a] == end == fde["end"]):
            raise AssertionError()
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == call]
        if not (ins.mnemonic == "call" and prior.target(ins) == a):
            raise AssertionError()
        pos = {0x51e9d40: 334704, 0x51e78c0: 325428}[tree]
        if not (fdes[tree]["end"] == tree+938 and read(tree, 938) == linked[pos:pos+938]):
            raise AssertionError()
        obj, sym = candidates[end-a]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
            raise AssertionError()
        table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        if not (len(table) == 80):
            raise AssertionError()
        nxt, val = (tree, "dying_next"), (drop, "drop_in_place$LT$pairs.."+value)
        it, panic, resume = (cleanup, "Drop$GT$4drop"), (PANIC, "panic_in_cleanup"), (RESUME, "_Unwind_Resume")
        targets = [(0x64df498, "handle_error"), (0x64df480, "_rjem_malloc"), nxt, nxt, val, nxt,
                   (RESERVE, "do_reserve_and_handle"), it, panic, it, panic,
                   (guard, "DropGuard$LT$u64$C$pairs.."+value), panic,
                   (vector, "Vec$LT$$LP$u64$C$pairs.."+value), resume, it, resume, panic]
        fields = operands(obj, sec, targets, links)
        children = {r["destination"]: r["symbol"] for r in fields}
        if not (all(children[r["destination"]] == r["symbol"] for r in fields)):
            raise AssertionError()
        helpers = []
        release = (0x64df4a0, "_rjem_sdallocx")
        edges = {drop: [release]*5, cleanup: [nxt, val, nxt], guard: [nxt, val, nxt],
                 RESERVE: [(0x64df498, "handle_error"), (0x5963650, "finish_grow"), (0x64df498, "handle_error")],
                 vector: [(0x5b0d280, "drop_in_place"), release]}
        for dest in (tree, drop, cleanup, guard, vector, RESERVE):
            co, cs = defs[children[dest]]
            part = co.get_section(cs["st_shndx"])
            data = part.data()
            if not (cs["st_size"] == len(data) and cs["st_value"] == 0):
                raise AssertionError()
            target = read(dest, fdes[dest]["end"]-dest)
            helper = dict(start=dest, symbol=cs.name, local_size=len(data), target_size=len(target),
                          local_sha256=sha(data), target_sha256=sha(target))
            if dest == tree:
                if not (len(data) == (958 if value == "TextRow" else 938)):
                    raise AssertionError()
                if len(data) == len(target):
                    rels = co.get_section_by_name(".rela"+part.name)
                    mask = {r["r_offset"]+j for r in rels.iter_relocations() for j in range(4)}
                    if not (any(x != y and i not in mask for i, (x, y) in enumerate(zip(data, target)))):
                        raise AssertionError()
                helper["miss"] = "local dying_next differs, Wave 20 linked body agrees"
            elif dest == 0x5b0a3c0:
                if not (len(data) == len(target) == 95):
                    raise AssertionError()
                if not (data[24:27].hex() == "4989df" and target[24:28].hex() == "4c8d7b08"):
                    raise AssertionError()
                helper["miss"] = "local drop passes pair, target passes pair + 8"
            else:
                if not (not fdes[dest]["lsda"]):
                    raise AssertionError()
                refs = operands(co, part, edges[dest], links)
                for r in refs:
                    if r["destination"] in (tree, drop):
                        if not (children[r["destination"]] == r["symbol"]):
                            raise AssertionError()
                helper["comparison"] = check(dest, data, refs, b"", target, b"")
                helper["relocations"] = refs
            print(hex(dest), len(data), len(target), helper.get("miss", "qualified helper"))
            helpers.append(helper)
        native = read(a, end-a)
        exception = read(lsda, len(table)) if lsda else b""
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", len(table))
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
                if not (str(e) == reason):
                    raise AssertionError()
            else:
                raise AssertionError("accepted corruption")
        print("rejected", len(cases), "mutations")
        rows.append(dict(start=a, end=end, fde=fde["fde"], source_offset=len(blob), symbol=sym.name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields, lsda_va=lsda, lsda=table.hex(), caller=parent,
                         call=call, value=value, helpers=helpers))
        blob += raw
    if not (rows[0]["symbol"] != rows[1]["symbol"]):
        raise AssertionError()
    return blob, dict(target_sha256=prior.SHA, records=rows)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-owned-tree-pairs-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO BTreeMap into_iter pair probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, direct caller, owned iterator cleanup and LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
