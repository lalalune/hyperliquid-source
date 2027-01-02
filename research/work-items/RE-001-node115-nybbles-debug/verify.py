"""Static RE-001 comparison of the Nibbles formatter on #115."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare
from fde_extents import fde_extents
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, END = 0x5bcc570, 0x5bcc6b2
BIN, DOC = HERE / "debug.bin", HERE / "comparison.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_debug(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j3",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out, "--", "-Csave-temps"],
                   check=True)
    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in
               (Path(out) / "release/deps").glob("nybbles_debug-*.nybbles_debug.*.rcgu.o")]
    funcs = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    (obj, sym), = [(o, s) for o, s in funcs if "Nibbles" in s.name and "Debug" in s.name]
    (unit, helper), = [(o, s) for o, s in funcs if "LowerHex" in s.name and "ruint" in s.name]
    text = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == text.data_size == END-A):
        raise AssertionError()
    rels = obj.get_section_by_name(".rela"+text.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    for r in rels.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        dest, kind = {0xed: (0x5bd39f0, 2), 0x10e: (0x940a3c, 2),
                      0x119: (0x64df6f0, 9), 0x137: (0x940a31, 2)}[r["r_offset"]]
        if not (r["r_info_type"] == kind and r["r_addend"] == -4):
            raise AssertionError()
        f = dict(offset=r["r_offset"], width=4, addend=-4, symbol=name, kind=kind, destination=dest)
        if dest == 0x5bd39f0:
            if not (name.removeprefix(".text.") == helper.name):
                raise AssertionError()
        elif kind == 9:
            if not (name.endswith("4core3fmt5write")):
                raise AssertionError()
        else:
            literal = obj.get_section(s["st_shndx"]).data()
            if not (s["st_value"] == 0 and b"Nibbles(0x" in literal):
                raise AssertionError()
            f["literal"] = literal.hex()
        fields.append(f)
    if not (len(fields) == 4):
        raise AssertionError()
    h = unit.get_section(helper["st_shndx"])
    if not (helper["st_value"] == 0 and helper["st_size"] == h.data_size):
        raise AssertionError()
    rels = unit.get_section_by_name(".rela"+h.name)
    hfields = [dict(offset=r["r_offset"], kind=r["r_info_type"], width=4, addend=r["r_addend"])
               for r in rels.iter_relocations()]
    return text.data(), sym.name, fields, h.data(), hfields


def qualify(raw, native, fields):
    if not (len(raw) == len(native)):
        raise AssertionError("length")
    m = compare(raw, native, fields)
    if not (m["relocation_qualified"]):
        raise AssertionError("literal")
    for r in fields:
        off = r["offset"]
        if not (A+off+4+struct.unpack_from("<i", native, off)[0] == r["destination"]):
            raise AssertionError("destination")
    return m


def run(out):
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {r["start"]: r["end"] for r in fde_extents(image)[1]}
    if not (fdes[A] == END and fdes[0x5bcc1b0] == 0x5bcc3ac):
        raise AssertionError()
    if not (read(0x5bcc2aa, 3) == b"\x48\x8d\x05"):
        raise AssertionError()
    if not (0x5bcc2b1+struct.unpack("<i", read(0x5bcc2ad, 4))[0] == A):
        raise AssertionError()
    if not (read(0x440cf6, 13) == b"add_leaf key "):
        raise AssertionError()
    if not ((0x64df6f0, 8, 0x1680500) in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())):
        raise AssertionError()
    raw, name, fields, h, hfields = compile_debug(out)
    size = len(h)
    if not (size == fdes[0x5bd39f0]-0x5bd39f0):
        raise AssertionError()
    helper_check = compare(h, read(0x5bd39f0, size), hfields)
    if not (helper_check["relocation_qualified"]):
        raise AssertionError()
    print("uncredited LowerHex", sha(h), helper_check)
    for r in fields:
        if "literal" in r:
            literal = bytes.fromhex(r["literal"])
            if not (read(r["destination"], len(literal)) == literal):
                raise AssertionError()
    native = read(A, END-A)
    metrics = qualify(raw, native, fields)
    print(SHA, hex(A), hex(END), sha(raw), name)
    print(metrics)
    print("LowerHex object / target lengths", size, fdes[0x5bd39f0]-0x5bd39f0)
    for off, why in [(0, "literal"), (0xed, "destination"), (None, "length")]:
        bad = bytearray(native)
        if off is None:
            bad.pop()
        else:
            bad[off] ^= 1
        try:
            qualify(raw, bad, fields)
        except AssertionError as e:
            if not (str(e) == why):
                raise AssertionError()
            print("rejected", off, why)
        else:
            raise AssertionError("corruption accepted")
    return raw, dict(start=A, end=END, target_sha256=SHA, target_body_sha256=sha(native),
                     source_body_sha256=sha(raw), symbol=name, comparison=metrics, relocations=fields,
                     lower_hex_sha256=sha(h), lower_hex_check=helper_check, lower_hex_fields=hfields)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(out)
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    w = dict(id="node115-nybbles-debug-5bcc570", component="foundation", target="node115",
             dependency="vendored-crates", start=A, end=END, target_body_sha256=doc["target_body_sha256"],
             label="nybbles 0.4.9 with ruint 1.20.0 Nibbles Debug::fmt (0x5bcc570)",
             evidence=str(DOC), source_kind="vendored Rust library compiler output",
             source=dict(path=str(BIN), encoding="binary", length=len(raw), offset=0, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE and equal-size Debug::fmt symbol",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < END and A < v["end"]]
    if mode == "--register":
        if not (hits in ([], [w])):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
