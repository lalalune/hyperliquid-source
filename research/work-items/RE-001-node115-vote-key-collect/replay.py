"""Compare owned string row collection and the length boundary in Map::try_fold."""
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
START, END, LSDA = 0x5ba6e50, 0x5ba73b2, 0x3faf6c
PARENT, CALL = 0x50fa520, 0x50fa58a
NEXT, TREE, DROP = 0x543f090, 0x51e4170, 0x5b1b8a0
RESUME, PANIC = 0x63f0a50, 0x64df4c0
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30), PANIC: ("panic_in_cleanup", 0x1680cab)}


def operands(obj, sec, targets, links):
    rels = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    for r, (dest, token) in zip(rels.iter_relocations(), targets, strict=True):
        symbol = syms.get_symbol(r["r_info_sym"])
        name = symbol.name
        if symbol["st_info"]["type"] == "STT_SECTION":
            name = obj.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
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
    defs = {s.name: (o, s) for o, s in symbols(out, "vkeys.vkeys.*.rcgu.o")}
    obj, sym = next((o, s) for name, (o, s) in defs.items()
                    if "SpecFromIter" in name and "9from_iter" in name and s["st_size"] == END-START)
    if not (fdes[START]["section"] == ".text" and fdes[START]["lsda"] == LSDA):
        raise AssertionError()
    if not (ledger[START] == END == fdes[START]["end"]):
        raise AssertionError()
    ins, = [i for i in prior.insns(read(PARENT, fdes[PARENT]["end"]-PARENT), PARENT) if i.address == CALL]
    if not (ins.mnemonic == "call" and prior.target(ins) == START):
        raise AssertionError()
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == END-START):
        raise AssertionError()
    table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
    if not (len(table) == 88):
        raise AssertionError()
    nxt, tree, drop = (NEXT, "8try_fold"), (TREE, "dying_next"), (DROP, "drop_in_place")
    release, panic, resume = (0x64df4a0, "_rjem_sdallocx"), (PANIC, "panic_in_cleanup"), (RESUME, "_Unwind_Resume")
    error = (0x64df498, "handle_error")
    targets = [nxt, release, tree, release, tree, release, (0x64df480, "_rjem_malloc"), nxt,
               (0x5963a10, "do_reserve_and_handle"), release, tree, release, tree, release, release,
               release, error, release, drop, panic, release, drop, (0x5b272d0, "drop_in_place"), resume, panic]
    fields = operands(obj, sec, targets, links)
    children = {r["destination"]: r["symbol"] for r in fields}
    if not (all(children[r["destination"]] == r["symbol"] for r in fields)):
        raise AssertionError()
    if not ("map..Map" in children[NEXT] and "GenericShunt" in children[DROP]):
        raise AssertionError()
    linked = HERE.parent / "RE-002-node115-wave20-mono-link" / "linked-code.bin"
    if not (fdes[TREE]["end"] == TREE+938 and read(TREE, 938) == linked.read_bytes()[312296:313234]):
        raise AssertionError()
    to, ts = defs[children[TREE]]
    local = to.get_section(ts["st_shndx"])
    if not (len(local.data()) == ts["st_size"] == 938):
        raise AssertionError()
    rels = to.get_section_by_name(".rela"+local.name)
    mask = {r["r_offset"]+j for r in rels.iter_relocations() for j in range(4)}
    misses = sum(x != y and i not in mask for i, (x, y) in enumerate(zip(local.data(), read(TREE, 938))))
    if not (misses > 0):
        raise AssertionError()
    print("dying_next local differences outside fields", misses, "of 938, Wave 20 linked match")
    helpers = []
    for dest, size, table_va, expected in [
        (NEXT, 551, 0x3a881c, [tree, release, (0x5630000, "Error$u20$as"), resume]),
        (DROP, 417, 0, [release, tree, release, tree, release, release]),
        (0x5b272d0, 120, 0, [release, release]),
        (0x5963a10, 142, 0, [error, (0x5963650, "finish_grow"), error]),
    ]:
        co, cs = defs[children[dest]]
        part = co.get_section(cs["st_shndx"])
        data = part.data()
        if not (len(data) == cs["st_size"] == size and cs["st_value"] == 0):
            raise AssertionError()
        if not (fdes[dest]["end"] == dest+size and (fdes[dest]["lsda"] or 0) == table_va):
            raise AssertionError()
        refs = operands(co, part, expected, links)
        if not (all(r["symbol"] == children[TREE] for r in refs if r["destination"] == TREE)):
            raise AssertionError()
        ex = b""
        if dest == NEXT:
            ex = co.get_section_by_name(".gcc_except_table." + cs.name.split(".llvm.")[0]).data()
            if not (len(ex) == 20):
                raise AssertionError()
            control, = [o.get_section(t["st_shndx"]).data()
                        for o, t in symbols(out, "vkeys.vkeys.*.rcgu.o", "control")
                        if "8try_fold" in t.name and "map..Map" in t.name]
            changed = [(i, x, y) for i, (x, y) in enumerate(zip(data, control, strict=True)) if x != y]
            if not (changed == [(0x98, 100, 99), (0x17a, 101, 100)]):
                raise AssertionError()
            try:
                check(dest, control, refs, ex, read(dest, size), read(table_va, len(ex)))
            except AssertionError as err:
                if not (str(err) == "instruction"):
                    raise AssertionError()
            else:
                raise AssertionError("accepted wrong length bound")
            print("strict bound rejected", changed)
        cmp = check(dest, data, refs, ex, read(dest, size), read(table_va, len(ex)) if ex else b"")
        print(hex(dest), cmp, "LSDA", len(ex))
        helpers.append(dict(start=dest, end=dest+size, symbol=cs.name, source_hex=data.hex(),
                            source_sha256=sha(data), target_sha256=sha(read(dest, size)),
                            relocations=refs, comparison=cmp, lsda_va=table_va, lsda=ex.hex()))
    a, end, lsda = START, END, LSDA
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
    record = dict(start=a, end=end, fde=fdes[a]["fde"], source_offset=0, symbol=sym.name,
                  target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                  relocations=fields, lsda_va=lsda, lsda=table.hex(), caller=PARENT,
                  call=CALL, helpers=helpers)
    return raw, dict(target_sha256=prior.SHA, records=[record])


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
        w = dict(id=f"node115-vote-key-collect-{a:x}", component="exchange", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec::from_iter consuming length-checked String and byte rows ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO owned String key length probe",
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
