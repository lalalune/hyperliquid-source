"""Static #115 placement result cleanup, issue 3929."""
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys


from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path("research/work-items")
sys.path.insert(0, str(BASE / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, fde_extents, load, prior, sha, upsert_windows

A, B = 0x562d170, 0x562d195
ROWS, ERR = 0x5625690, 0x5630000
BIN, DOC = HERE / "objects.bin", HERE / "records.json"


def compile_probe(tmp):
    subprocess.run(["bash", HERE / "build.sh", tmp], check=True)
    data = (tmp / "first.o").read_bytes()
    obj = ELFFile(io.BytesIO(data))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "drop_in_place$LT$placement..Placement" in s.name]
    sec = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == B-A):
        raise AssertionError()
    rel = obj.get_section_by_name(".rela"+sec.name)
    fields, helpers = [], {}
    for r, (role, dest, off) in zip(rel.iter_relocations(),
                                     [("Rows", ROWS, 25), ("Error", ERR, 33)], strict=True):
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        helper = obj.get_section(ref["st_shndx"])
        if not ("drop_in_place$LT$placement.."+role+"$GT$" in helper.name):
            raise AssertionError()
        if not ((r["r_info_type"], r["r_addend"], r["r_offset"]) == (4, -4, off)):
            raise AssertionError()
        fields.append(dict(offset=off, width=4, kind=4, addend=-4,
                           symbol=helper.name.removeprefix(".text."), destination=dest))
        helpers[role] = dict(start=dest, source_length=helper.data_size, source_sha256=sha(helper.data()))
    cfi, = [f for f in obj.get_dwarf_info().EH_CFI_entries()
            if "address_range" in f.header and f["address_range"] == sec.data_size]
    if not (cfi["initial_location"] == 0 and not cfi.lsda_pointer):
        raise AssertionError()
    return data, sym.name, sec.data(), fields, helpers, cfi.get_decoded().table


def run(tmp):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux x86-64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    fde = fdes[A]
    if not (fde["end"] == B and fde["section"] == ".text" and fde["lsda"] is None):
        raise AssertionError()
    with (BASE / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = [r for r in csv.DictReader(f, delimiter="\t") if int(r["start_va"], 16) == A]
    if not (not row["same_neighbour_attribution_inference"] and int(row["end_va"], 16) == B):
        raise AssertionError()

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return image[off:off+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    callers = []
    for parent, setup, producer, err_check, first, second in [
            (0x558bb80, 0x558be25, 0x5af2180, 0x558c09f, 0x558c495, 0x558c4c9),
            (0x5591ce0, 0x5591f85, 0x5af3990, 0x55921ff, 0x55925f5, 0x5592629)]:
        ins = {i.address: i for i in prior.insns(body(parent), parent)}
        paths = {setup: "rdi, [rsp + 0xd0]", setup+40: "xmmword ptr [rsp + 0xc0], xmm0",
                 err_check: "word ptr [rsp + 0x40], 0x1a2", first-8: "rdi, [rsp + 0xc0]",
                 second-8: "rdi, [rsp + 0xc0]"}
        for pc, operand in paths.items():
            if not (ins[pc].op_str == operand):
                raise AssertionError((hex(pc), ins[pc].op_str))
        if not (ins[setup+37].op_str == "xmm0, xmm0" and ins[setup+37].mnemonic == "xorps"):
            raise AssertionError()
        for pc, dest in [(first, A), (second, A), (setup+32, producer)]:
            if not (ins[pc].mnemonic == "call" and prior.target(ins[pc]) == dest):
                raise AssertionError()
            paths[pc] = ins[pc].op_str
        callers.append(dict(start=parent, end=fdes[parent]["end"], sha256=sha(body(parent)),
                            sites={hex(pc): ins[pc].bytes.hex() for pc in paths},
                            setup=read(setup, 48).hex()))
    native = body(A)
    data, name, raw, fields, helpers, rows = compile_probe(tmp)
    placed = bytearray(raw)
    for r in fields:
        off = r["offset"]
        if not (raw[off-1:off+4] == bytes([0xe9, 0, 0, 0, 0])):
            raise AssertionError()
        struct.pack_into("<i", placed, off, r["destination"]-4-A-off)
    metrics = check(A, raw, fields, b"", native, b"")
    if not (placed == native):
        raise AssertionError()
    for h in helpers.values():
        b = body(h["start"])
        h.update(target_length=len(b), target_sha256=sha(b))

    def rules(row):
        return [row["cfa"].reg, row["cfa"].offset, row[16].type, row[16].arg]

    source, = rows
    if not (source["pc"] == 0 and rules(source) == [7, 8, "OFFSET", -8]):
        raise AssertionError()
    # There are no stack adjustments. Check the target CIE and all FDE program bytes.
    cie = read(fde["cie"], 4+int.from_bytes(read(fde["cie"], 4), "little"))
    frame = read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little"))
    if not (cie[8:].startswith(b"\x01zR\0\x01\x78\x10\x01\x1b\x0c\x07\x08\x90\x01")):
        raise AssertionError()
    if not (frame[16:] == bytes(len(frame)-16)):
        raise AssertionError()
    for j in range(39):
        bad = bytearray(native)
        if j < 37:
            bad[j] ^= 1
        elif j == 37:
            bad.pop()
        else:
            bad.append(0)
        try:
            check(A, raw, fields, b"", bad, b"")
        except AssertionError as exc:
            if not (str(exc) in ("destination", "extent", "instruction")):
                raise AssertionError()
        else:
            raise AssertionError("accepted mutation")
    print("two equal compiler objects", sha(data))
    print(hex(A), len(raw), metrics["raw_equal_bytes"], "raw, 29 fixed, 39 rejected mutations")
    for key, h in helpers.items():
        print(key, hex(h["start"]), h["source_length"], h["target_length"], "bytes, uncredited")
    doc = dict(target_sha256=prior.SHA, records=[dict(start=A, end=B, source_offset=0, symbol=name,
               fde=fde["fde"], fde_hex=frame.hex(), cie_hex=cie.hex(), cfi=rules(source), lsda=None,
               target_body_sha256=sha(native), source_body_sha256=sha(raw), relocations=fields,
               comparison=metrics)], callers=callers, helpers=helpers)
    return raw, (json.dumps(doc, indent=2)+"\n").encode()


def main(mode, out):
    if not (mode in ("--record", "--check", "--register")):
        raise AssertionError()
    raw, doc = run(Path(out))
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(doc)
        return
    if not (raw == BIN.read_bytes() and doc == DOC.read_bytes()):
        raise AssertionError()
    reg = load()
    row = json.loads(doc)["records"][0]
    for target in (ROWS, ERR):
        h, = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] == target]
        if not (h["dependency"] == "rust-core"):
            raise AssertionError()
        if not (h["target_body_sha256"] == next(v["target_sha256"] for v in json.loads(doc)["helpers"].values()
                                               if v["start"] == target)):
            raise AssertionError()
    w = dict(id="node115-placement-result-drop-562d170", target="node115",
             component="orderbook", dependency="rust-core", start=A, end=B,
             label="core::ptr::drop_in_place of placement result layout probe (0x562d170)",
             target_body_sha256=row["target_body_sha256"], evidence=str(DOC),
             source_kind="rustc 1.95.0 placement result drop glue",
             source=dict(path=str(BIN), encoding="binary", offset=0, length=B-A, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE and compiler symbol, two placement callers, four cleanup calls",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    pins = {str(BIN): sha(raw), str(DOC): sha(doc)}
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < B and A < v["end"]]
    if mode == "--register":
        if not (not hits or hits == [w]):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/dep-rust-core-l1map-row-drops.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main(*sys.argv[1:])
