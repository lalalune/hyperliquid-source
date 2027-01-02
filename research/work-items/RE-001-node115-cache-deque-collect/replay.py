"""Compare Vec collection from the owned client cache deque and its cleanup edge."""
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
START, END, LSDA = 0x5b99c80, 0x5b99ee5, 0x3fa248
PARENT, CALL = 0x516cc90, 0x516ccbc
SLICE, VECTOR, ITER = 0x57d76b0, 0x5b0ea80, 0x5b14990
RESUME, PANIC = 0x63f0a50, 0x64df4c0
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
    defs = {s.name: (o, s) for o, s in symbols(out, "cache.cache.*.rcgu.o")}
    obj, sym = next((o, s) for name, (o, s) in defs.items()
                    if "SpecFromIterNested" in name and "9from_iter" in name and s["st_size"] == END-START)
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
    if not (len(table) == 48):
        raise AssertionError()
    drop = (SLICE, "drop_in_place$LT$$u5b$$LP$u64")
    release = (0x64df4a0, "_rjem_sdallocx")
    panic, resume = (PANIC, "panic_in_cleanup"), (RESUME, "_Unwind_Resume")
    targets = [(0x64df498, "handle_error"), (0x64df480, "_rjem_malloc"), drop, drop, release,
               drop, release, (VECTOR, "drop_in_place$LT$alloc..vec..Vec"), panic,
               (ITER, "vec_deque..into_iter..IntoIter"), resume, panic]
    fields = operands(obj, sec, targets, links)
    children = {r["destination"]: r["symbol"] for r in fields}
    if not (all(children[r["destination"]] == r["symbol"] for r in fields)):
        raise AssertionError()
    co, cs = defs[children[ITER]]
    part = co.get_section(cs["st_shndx"])
    data = part.data()
    if not (len(data) == cs["st_size"] == 212 and cs["st_value"] == 0):
        raise AssertionError()
    if not (fdes[ITER]["end"] == ITER+212 and fdes[ITER]["lsda"] == 0x3f2348):
        raise AssertionError()
    exception = co.get_section_by_name(".gcc_except_table." + cs.name).data()
    if not (len(exception) == 32):
        raise AssertionError()
    refs = operands(co, part, [drop, drop, release, drop, release, resume, panic], links)
    if not (all(r["symbol"] == children[r["destination"]] for r in refs)):
        raise AssertionError()
    cmp = check(ITER, data, refs, exception, read(ITER, 212), read(0x3f2348, 32))
    print(hex(ITER), "iterator drop", cmp, "LSDA", len(exception))
    helper = dict(start=ITER, end=ITER+212, fde=fdes[ITER]["fde"], source_hex=data.hex(), symbol=cs.name, source_sha256=sha(data), target_sha256=sha(read(ITER, 212)),
                  relocations=refs, comparison=cmp, lsda_va=0x3f2348, lsda=exception.hex())
    # Check independent evidence for the two local misses, including Arc release slots.
    cache = HERE.parent / "RE-012-node115-client-cache-map"
    linked = HERE.parent / "RE-002-node115-hashbrown-wave20-glue-link" / "linked-code.bin"
    if not (fdes[VECTOR]["end"] == VECTOR+94 and read(VECTOR, 94) == linked.read_bytes()[32702:32796]):
        raise AssertionError()
    prior_row = json.loads((cache / "records.json").read_text())["records"][3]
    if not (fdes[SLICE]["end"] == SLICE+180 == prior_row["end"] and prior_row["start"] == SLICE):
        raise AssertionError()
    rows = (cache / "rebuilt.bin").read_bytes()[2224:2404]
    if not (sha(rows) == prior_row["source_body_sha256"]):
        raise AssertionError()
    slots = [0x64e4f98, 0x64e4fa0, 0x64e4fa0, PANIC, 0x57d6c60, RESUME, PANIC]
    edges = [dict(r, destination=t) for r, t in zip(prior_row["relocations"], slots, strict=True)]
    if not (links[slots[0]] == 0x5a8d7c0 and links[slots[1]] == 0x5a8b3e0):
        raise AssertionError()
    print(hex(SLICE), "prior slice", check(SLICE, rows, edges, b"", read(SLICE, 180), b""))
    for dest in (SLICE, VECTOR):
        size = defs[children[dest]][1]["st_size"]
        if not (size != fdes[dest]["end"]-dest):
            raise AssertionError()
        print(hex(dest), "local miss", size, "vs", fdes[dest]["end"]-dest)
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
                  call=CALL, iterator_drop=helper)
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
        w = dict(id=f"node115-cache-deque-collect-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec::from_iter consuming a deque of 24-byte client cache rows ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO VecDeque into_iter cache row probe",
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
