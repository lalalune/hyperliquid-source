"""Compare #115's transaction error destructor to the locked REVM type."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import BASE, check, prior, sha, fde_extents, load, upsert_windows

REVM = HERE.parent / "RE-002-i11389-revm-lazy-opcodes/harness"
A, END = 0x5bd7a40, 0x5bd7aa1
FREE = 0x64df4a0
BIN, DOC = HERE / "invalid.bin", HERE / "comparison.json"


def compile_drop(out):
    cmd = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "--edition=2021",
           "--crate-type=rlib", "--emit=obj", "--out-dir", out]
    for base, name, dep in [(BASE, "allocator", "tikv-jemallocator"),
                            (REVM, "revm", "revm-context-interface")]:
        target = out / name
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                        "-j4", "--manifest-path", base / "Cargo.toml", "--target-dir", target,
                        "-p", dep], check=True)
        deps = target / "release/deps"
        crate = dep.replace("-", "_")
        lib, = deps.glob(f"lib{crate}-*.rlib")
        cmd += ["-L", f"dependency={deps}", "--extern", f"{crate}={lib}"]
    subprocess.run(cmd + [HERE / "invalid.rs"], check=True)
    obj = ELFFile(io.BytesIO((out / "invalid.o").read_bytes()))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if "drop_in_place$LT$revm_context_interface..result..InvalidTransaction$GT$" in s.name]
    text = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == text.data_size == END-A):
        raise AssertionError()
    if not (obj.get_section_by_name(".gcc_except_table." + sym.name) is None):
        raise AssertionError()
    rels = obj.get_section_by_name(".rela" + text.name)
    syms = obj.get_section(rels["sh_link"])
    fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=syms.get_symbol(r["r_info_sym"]).name, destination=FREE)
              for r in rels.iter_relocations()]
    if not ([(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in fields] == [
        (57, 9, "_rjem_sdallocx", -4), (93, 9, "_rjem_sdallocx", -4)]):
        raise AssertionError()
    return text.data(), sym.name, fields


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def relative(field, base):
        return base + struct.unpack("<i", read(field, 4))[0]

    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    if not (fdes[A]["end"] == END and fdes[A]["lsda"] is None):
        raise AssertionError()
    if not (fdes[0x5bd74a0]["end"] == 0x5bd79af and fdes[0x5bd74a0]["lsda"] == 0x3fcb84):
        raise AssertionError()
    if not (read(0x5bd799a, 9).hex() == "833b0674084889dfe8"):
        raise AssertionError()
    if not (relative(0x5bd79a3, 0x5bd79a7) == A):
        raise AssertionError()
    if not (relative(0x5bd74b4, 0x5bd74b8) == 0x940dc0):
        raise AssertionError()
    if not (relative(0x940dc0+6*4, 0x940dc0) == 0x5bd758c):
        raise AssertionError()
    if not (read(0x5bd758c, 8).hex() == "4c8b7308488b4310"):
        raise AssertionError()
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    if not (links[FREE] == 0x635de30 and links[0x64ec250] == 0x5be0180):
        raise AssertionError()
    for call in [0x5bd7662, 0x5bd77c9]:
        if not (read(call, 2) == b"\xff\x15" and relative(call+2, call+6) == 0x64ec250):
            raise AssertionError()
    if not (fdes[0x5be0180]["end"] == 0x5be0713):
        raise AssertionError()
    if not (relative(0x5be018a, 0x5be018e) == 0x941e90):
        raise AssertionError()
    if not (relative(0x941e90, 0x941e90) == 0x5be0197):
        raise AssertionError()
    if not (relative(0x5be01a5, 0x5be01a9) == 0x941f2e):
        raise AssertionError()
    if not (read(0x941f2e, 36) == b"priority fee is greater than max fee"):
        raise AssertionError()
    if not (relative(0x941e90+6*4, 0x941e90) == 0x5be0510):
        raise AssertionError()
    if not (relative(0x5be0551, 0x5be0555) == 0x44f8f3):
        raise AssertionError()
    template = b"\x0flack of funds (\xc0\x0f) for max fee (\xc0\x01)\0"
    if not (read(0x44f8f3, len(template)) == template):
        raise AssertionError()
    print("caller 0x5bd74a0 cleanup", read(0x5bd799a, 13).hex(), "tag 6", template.hex())
    raw, symbol, fields = compile_drop(out)
    native = read(A, END-A)
    metrics = check(A, raw, fields, None, native, None)
    print(prior.SHA, hex(A), hex(END), symbol, sha(raw))
    print(metrics)
    for off, error in [(9, "instruction"), (57, "destination"), (93, "destination"), (None, "extent")]:
        bad = bytearray(native)
        if off is None:
            bad.pop()
        else:
            bad[off] ^= 1
        try:
            check(A, raw, fields, None, bad, None)
        except AssertionError as e:
            if not (str(e) == error):
                raise AssertionError()
            print("rejected", off, error)
        else:
            raise AssertionError("mutation accepted")
    return raw, dict(target_sha256=prior.SHA, start=A, end=END, target_body_sha256=sha(native),
                     source_body_sha256=sha(raw), symbol=symbol, comparison=metrics, relocations=fields)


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
    w = dict(id="node115-revm-invalid-drop-5bd7a40", component="foundation", dependency="rust-core",
             target="node115", start=A, end=END, target_body_sha256=doc["target_body_sha256"],
             label="core::ptr::drop_in_place<revm_context_interface::result::InvalidTransaction> (0x5bd7a40)",
             evidence=str(DOC), source_kind="rustc 1.95.0 drop glue for revm-context-interface 41.0.0",
             source=dict(path=str(BIN), encoding="binary", length=len(raw), offset=0, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE, cleanup call and same-size drop_in_place symbol",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    reg = load()
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < END and A < v["end"]]
    if mode == "--register":
        if not (hits in ([], [w])):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
