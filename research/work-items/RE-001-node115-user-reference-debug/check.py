"""Static #115 User reference Debug, issue 3929."""
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path("research/work-items")
sys.path.insert(0, str(BASE / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, fde_extents, load, prior, sha, upsert_windows

sys.path.insert(0, str(BASE / "RE-001-node115-runtime-config-rmp"))
from replay import frames

A, B = 0x53d4e60, 0x53d4eaa
VT, FMT = 0x64a1710, 0x438f6b
GOT = {0x64e0ae0: 0x150d0c0, 0x64df6f0: 0x1680500}
BIN, DOC = HERE / "objects.bin", HERE / "records.json"


def compile_probe(tmp):
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=2"]
    subprocess.run(flags + ["--crate-type=rlib", HERE / "addr.rs", "-o", tmp / "libaddr.rlib"], check=True)
    for file in ["first.o", "repeat.o"]:
        subprocess.run(flags + ["--crate-type=lib", "--emit=obj", "--extern",
                                f"addr={tmp}/libaddr.rlib", HERE / "user.rs", "-o", tmp / file], check=True)
    data = (tmp / "first.o").read_bytes()
    if not (data == (tmp / "repeat.o").read_bytes()):
        raise AssertionError()
    obj = ELFFile(io.BytesIO(data))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "$RF$T$u20$as$u20$core..fmt..Debug" in s.name]
    sec = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == B-A):
        raise AssertionError()
    vt, = [s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")]
    vr = obj.get_section_by_name(".rela"+vt.name)
    v, = vr.iter_relocations()
    if not ((v["r_info_type"], v["r_addend"], v["r_offset"]) == (1, 0, 24)):
        raise AssertionError()
    if not (obj.get_section(vr["sh_link"]).get_symbol(v["r_info_sym"])["st_shndx"] == sym["st_shndx"]):
        raise AssertionError()
    if not (vt.data() == struct.pack("<4Q", 0, 8, 8, 0)):
        raise AssertionError()
    rel = obj.get_section_by_name(".rela"+sec.name)
    fields = []
    spec = [("Address$u20$as$u20$core..fmt..Display", 0x64e0ae0, 37, 9),
            (".Lanon", FMT, 56, 2), ("core3fmt5write", 0x64df6f0, 65, 9)]
    for r, (role, dest, off, kind) in zip(rel.iter_relocations(), spec, strict=True):
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        if not (role in ref.name and (r["r_info_type"], r["r_addend"], r["r_offset"]) == (kind, -4, off)):
            raise AssertionError()
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=ref.name, destination=dest))
        if dest == FMT:
            if not (ref["st_value"] == 0):
                raise AssertionError()
            template = obj.get_section(ref["st_shndx"]).data()
            if not (len(template) == ref["st_size"] == 10):
                raise AssertionError()
        else:
            if not (ref["st_shndx"] == "SHN_UNDEF"):
                raise AssertionError()
    if not (not any(s.name.startswith(".gcc_except_table") for s in obj.iter_sections())):
        raise AssertionError()
    return data, sym.name, sec.data(), fields, template, vt.data()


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

    data, name, raw, fields, template, vt = compile_probe(tmp)
    if not (vt == read(VT, len(vt)) and template == read(FMT, len(template))):
        raise AssertionError()
    if not (template == bytes.fromhex("055573657228c0012900")):
        raise AssertionError()
    slots = {VT+24: A, VT+56: 0x4d99fa0, **GOT}
    relas = [r for r in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if r[0] in slots or VT <= r[0] < VT+32]
    if not (sorted(relas) == sorted((a, 8, b) for a, b in slots.items())):
        raise AssertionError()
    caller = 0x4e04910
    ins = {i.address: i for i in prior.insns(body(caller), caller)}
    if not (ins[0x4e04a01].mnemonic == "lea" and prior.target(ins[0x4e04a01]) == VT):
        raise AssertionError()
    if not (prior.target(ins[0x4e04a08]) == VT+32 and ins[0x4e04a08].mnemonic == "lea"):
        raise AssertionError()
    if not (ins[0x4e04aa5].op_str == "r8, r14"):
        raise AssertionError()
    if not (ins[0x4e04a9f].op_str == "rdx, rbx" and ins[0x4e04aa8].op_str == "rbp"):
        raise AssertionError()
    if not (ins[0x4e04aa8].mnemonic == "call"):
        raise AssertionError()
    helpers = {hex(a): sha(body(a)) for a in [caller, 0x4d99fa0, *GOT.values()]}
    native = body(A)
    placed = bytearray(raw)
    for r in fields:
        off = r["offset"]
        if not (raw[off:off+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i", placed, off, r["destination"]-4-A-off)
    metrics = check(A, raw, fields, b"", native, b"")
    if not (placed == native):
        raise AssertionError()
    cfi = dict(frames(prior.NODE, {(A, B)}))[A, B]
    if not (len(cfi) == 4 and frames(tmp / "first.o", {(0, B-A)}) == [((0, B-A), cfi)]):
        raise AssertionError()
    for j in range(76):
        bad = bytearray(native)
        if j < 74:
            bad[j] ^= 1
        elif j == 74:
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
    print(hex(A), len(raw), metrics["raw_equal_bytes"], "raw, 62 fixed, 76 rejected mutations")
    print("template", hex(FMT), template.hex(), "vtable", hex(VT), vt.hex())
    print("CFI", cfi)
    doc = dict(target_sha256=prior.SHA, records=[dict(start=A, end=B, source_offset=0, symbol=name,
               fde=fde["fde"], cfi=cfi, lsda=None, target_body_sha256=sha(native), source_body_sha256=sha(raw),
               relocations=fields, comparison=metrics)], caller=caller, references=helpers, rela=relas,
               sites={hex(a): ins[a].bytes.hex() for a in (0x4e04a01, 0x4e04a08, 0x4e04a9f, 0x4e04aa5, 0x4e04aa8)},
               vtable_hex=vt.hex(), template_hex=template.hex())
    return raw, (json.dumps(doc, indent=2)+"\n").encode()


def main(mode):
    if not (mode in ("--record", "--check", "--register")):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, doc = run(Path(tmp))
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(doc)
        return
    if not (raw == BIN.read_bytes() and doc == DOC.read_bytes()):
        raise AssertionError()
    reg = load()
    row = json.loads(doc)["records"][0]
    for key, digest in json.loads(doc)["references"].items():
        h, = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] == int(key, 16)]
        if not (h["target_body_sha256"] == digest):
            raise AssertionError()
    w = dict(id="node115-user-reference-debug-53d4e60", target="node115",
             component="orderbook", dependency="rust-core", start=A, end=B,
             label="Debug for a double reference to User in L1Map formatting (0x53d4e60)",
             target_body_sha256=row["target_body_sha256"], evidence=str(DOC),
             source_kind="rustc 1.95.0 Debug reference adapter",
             source=dict(path=str(BIN), encoding="binary", offset=0, length=B-A, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE and compiler symbol, L1Map key formatting vtable slot +24",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    pins = {str(BIN): sha(raw), str(DOC): sha(doc)}
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < B and A < v["end"]]
    if mode == "--register":
        if not (not hits or hits == [w]):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/dep-rust-core-ref-fmt-forward.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main(*sys.argv[1:])
