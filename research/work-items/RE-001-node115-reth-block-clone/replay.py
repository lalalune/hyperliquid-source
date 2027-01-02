"""Static comparison of the Reth115 sealed block clone and two vector clones."""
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
BLOCK, TXS, OMMERS = 0x5ba73c0, 0x5b48d60, 0x5b45d00
HEADER, TX = 0x5b550b0, 0x5acd160
DROP_TXS, DROP_OMMERS = 0x5b145b0, 0x5b26350
ERROR, MALLOC, COPY, RESUME, PANIC = 0x64df498, 0x64df480, 0x64df508, 0x63f0a50, 0x64df4c0
GOT = {ERROR: 0x141e264, MALLOC: 0x6355830, PANIC: 0x1680cab}
HINT = {ERROR: "handle_error", MALLOC: "_rjem_malloc", COPY: "memcpy", TX: "..Tx$",
        HEADER: "..Header$", TXS: "vec..Vec", OMMERS: "vec..Vec", DROP_TXS: "..Tx$",
        DROP_OMMERS: "..Header$", RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup"}
CASES = {
    BLOCK: (539, 0x3fafc4, 60, [HEADER, TXS, OMMERS, ERROR, MALLOC, COPY, COPY,
                              DROP_OMMERS, DROP_TXS, RESUME, PANIC, PANIC]),
    TXS: (298, 0x3f5820, 40, [ERROR, MALLOC, TX, COPY, ERROR, DROP_TXS, RESUME, PANIC]),
    OMMERS: (294, 0x3f55b4, 40, [ERROR, MALLOC, HEADER, COPY, ERROR, DROP_OMMERS, RESUME, PANIC]),
}
CALLS = [(0x5af7a60, 0x5af7a7d, 0x5af7a88), (0x5af7b60, 0x5af7b82, 0x5af7b8f),
         (0x5af7fd0, 0x5af7feb, 0x5af7ff8)]
LABELS = {BLOCK: "Reth sealed block Clone before Reth115 conversion (layout probe)"}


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
    if not (ledger[BLOCK] == 0x5ba75db):
        raise AssertionError()
    for parent, call, convert in CALLS:
        ins = {i.address: i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent)}
        if not (ins[call].mnemonic == ins[convert].mnemonic == "call"):
            raise AssertionError()
        if not (prior.target(ins[call]) == BLOCK and prior.target(ins[convert]) == 0x64e22d0):
            raise AssertionError()
        print("caller", hex(parent), "clone", hex(call), "convert", hex(convert))
    if not (links[0x64e22d0] == 0x176b890):
        raise AssertionError()
    key, = prior.insns(read(0x5af7ab1, 7), 0x5af7ab1)
    if not (prior.target(key) == 0x93e49a and read(0x93e49a, 7) == b"Reth115"):
        raise AssertionError()
    for section, slot, name in [(".rela.dyn", COPY, "memcpy"),
                                 (".rela.plt", prior.target(prior.insns(read(RESUME, 6), RESUME)[0]),
                                  "_Unwind_Resume")]:
        rel = elf.get_section_by_name(section)
        dyn = elf.get_section(rel["sh_link"])
        if not ([dyn.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()
                if r["r_offset"] == slot] == [name]):
            raise AssertionError()

    defs = list(symbols(out, "block.block.*.rcgu.o"))
    matched = {}
    matched[BLOCK], = [s.name for _, s in defs if "..Block$LT$" in s.name and "5clone" in s.name]
    control, = [s for _, s in symbols(out, "block.block.*.rcgu.o", "control")
                if "..Block$LT$" in s.name and "5clone" in s.name]
    if not (control["st_size"] == 559 != CASES[BLOCK][0]):
        raise AssertionError()
    print("transaction without drop rejected", control["st_size"], "vs", CASES[BLOCK][0])
    rows, blob = [], b""
    for a, (length, lsda, size, targets) in CASES.items():
        fde = fdes[a]
        end = fde["end"]
        if not (fde["section"] == ".text" and fde["lsda"] == lsda and end-a == length):
            raise AssertionError()
        (obj, sym), = [(o, s) for o, s in defs if s.name == matched[a]]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == length):
            raise AssertionError()
        table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        if not (len(table) == size):
            raise AssertionError()
        rels = obj.get_section_by_name(".rela"+sec.name)
        syms = obj.get_section(rels["sh_link"])
        fields = []
        for r, dest in zip(rels.iter_relocations(), targets, strict=True):
            source = syms.get_symbol(r["r_info_sym"])
            name = source.name or obj.get_section(source["st_shndx"]).name
            kind = 9 if dest in GOT or dest == COPY else 4
            if not (r["r_info_type"] == kind and r["r_addend"] == -4 and HINT[dest] in name):
                raise AssertionError()
            if dest in (TXS, OMMERS, HEADER):
                if not (matched.setdefault(dest, name) == name):
                    raise AssertionError()
            if dest in (DROP_TXS, DROP_OMMERS):
                if not ("drop_in_place" in name and "Vec" in name):
                    raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                if not (links[dest] == GOT[dest]):
                    raise AssertionError()
                field["relative_addend"] = GOT[dest]
            fields.append(field)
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
                         relocations=fields, lsda_va=lsda, lsda=table.hex()))
        blob += raw
    if not (matched[TXS] != matched[OMMERS]):
        raise AssertionError()
    if not (read(0x5ba75c4, 3) == bytes.fromhex("ff5020")):
        raise AssertionError()
    return blob, dict(target_sha256=prior.SHA, records=rows[:1], helpers=rows[1:], callers=CALLS,
                      control_size=control["st_size"])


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
        w = dict(id=f"node115-reth-block-clone-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO once_cell 1.21.4 and bytes 1.11.1 block Clone probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, three Reth115 conversion callers and LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
