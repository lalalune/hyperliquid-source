"""Check the two node 115 primitive-types Distribution specializations."""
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
A, B, FILL, SLOT = 0x5bb8b10, 0x5bb8e10, 0x5bbba70, 0x64ec1b8
CASES = {
    A: ("H160", 763, 0x4230ba0, 0x4230bb2),
    B: ("H256", 1219, 0x5a77350, 0x5a77751),
}
LABELS = {a: f"primitive_types Standard::sample::<OsRng> for {v[0]}" for a, v in CASES.items()}
FILL_FIELDS = [
    (9, 0x64e22f8, "getrandom_inner", 0x17718f0),
    (9, 0x64df480, "malloc", 0x6355830),
    (2, 0x64bd7c0, "anon.", None),
    (9, 0x64ec1c8, "Display", 0x5bbbb10),
    (2, 0x438045, "anon.", None),
    (2, 0x64bd788, "anon.", None),
    (9, 0x64df6b8, "panic_fmt", 0x1680e80),
    (9, 0x64df490, "handle_alloc_error", 0x141e251),
    (4, 0x5bbb9a0, "drop_in_place", None),
    (4, 0x63f0a50, "_Unwind_Resume", None),
    (9, 0x64df4c0, "panic_in_cleanup", 0x1680cab),
]


def symbols(out, pattern):
    for path in (out / "obj").glob(pattern):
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
    defs = list(symbols(out, "sample.sample.*.rcgu.o"))
    negative = list(symbols(out, "control.primitive_types-*.rcgu.o"))
    rows, blob, fill_names = [], b"", set()
    for a in (A, B, FILL):
        fde = fdes[a]
        end, lsda = fde["end"], fde["lsda"]
        if not (fde["section"] == ".text"):
            raise AssertionError()
        details = {}
        if a != FILL:
            ty, length, parent, call = CASES[a]
            if not (ledger[a] == end == a+length and lsda is None):
                raise AssertionError()
            insn, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == call]
            if not (insn.mnemonic == "call" and prior.target(insn) == a):
                raise AssertionError()
            (obj, sym), = [(o, s) for o, s in defs if f"Distribution$LT$primitive_types..{ty}" in s.name
                        and "Standard$GT$6sample" in s.name]
            control, = [s for _, s in negative if ty+"9randomize" in s.name]
            if not (control["st_size"] == length-3):
                raise AssertionError()
            details = dict(caller=parent, call=call, control=control.name, control_size=control["st_size"])
            expected = [(9, SLOT, "OsRng", FILL)]
            print(ty, "call", hex(call), "randomize rejected", control["st_size"], "vs", length)
        else:
            if not (end == a+156 and lsda == 0x3fb56c and len(fill_names) == 1):
                raise AssertionError()
            (obj, sym), = [(o, s) for o, s in symbols(out, "sample.rand_core-*.rcgu.o") if s.name in fill_names]
            expected = FILL_FIELDS
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
            raise AssertionError()
        ex = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = ex.data() if ex else b""
        if not (len(table) == (36 if lsda else 0)):
            raise AssertionError()
        fields = []
        rels = obj.get_section_by_name(".rela"+sec.name)
        syms = obj.get_section(rels["sh_link"])
        for r, (kind, dest, hint, addend) in zip(rels.iter_relocations(), expected, strict=True):
            name = syms.get_symbol(r["r_info_sym"]).name
            if not (hint in name and r["r_info_type"] == kind and r["r_addend"] == -4):
                raise AssertionError()
            off = r["r_offset"]
            field = dict(offset=off, width=4, kind=kind, addend=-4, symbol=name, destination=dest)
            if kind == 9:
                if not (links[dest] == addend):
                    raise AssertionError()
                field["relative_addend"] = addend
            if dest == SLOT:
                if not (off == 28 and "10fill_bytes" in name):
                    raise AssertionError()
                fill_names.add(name)
            fields.append(field)
        native = read(a, end-a)
        exception = read(lsda, len(table)) if lsda else b""
        metrics = check(a, raw, fields, table, native, exception)
        if a != FILL:
            ops = list(prior.insns(native, a))
            calls = [i for i in ops if i.mnemonic == "call"]
            if not (len(calls) == (20 if a == A else 32) and all(i.op_str == "r14" for i in calls)):
                raise AssertionError()
            if not (ops[-1].mnemonic == "ret" and ops[-1].address == end-1):
                raise AssertionError()
            details["indirect_calls"] = [i.address for i in calls]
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
                         relocations=fields, lsda_va=lsda, lsda=table.hex(), **details))
        blob += raw
    if not (links[0x64bd788] == 0x44cd8c):
        raise AssertionError()
    if not (struct.unpack("<QII", read(0x64bd790, 16)) == (63, 63, 13)):
        raise AssertionError()
    if not (read(0x44cd8c, 63).endswith(b"/rand_core-0.6.4/src/os.rs")):
        raise AssertionError()
    if not (read(0x438045, 10) == b"\x07Error: \xc0\x00"):
        raise AssertionError()
    if not (struct.unpack("<QQQ", read(0x64bd7c0, 24)) == (0, 4, 4)):
        raise AssertionError()
    print("slot", hex(SLOT), "->", hex(links[SLOT]), "rand_core-0.6.4/src/os.rs:63:13")
    return blob, dict(target_sha256=prior.SHA, records=rows[:2], helpers=rows[2:])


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
        w = dict(id=f"node115-primitive-hash-sample-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO primitive-types 0.12.2 Distribution probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, direct caller and shared OsRng GOT slot, equal-size compiler symbol",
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
