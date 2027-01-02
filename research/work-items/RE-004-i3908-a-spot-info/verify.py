"""Offline, unplaced SpotInfo visitor comparison for node #115."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x2F88750
END = 0x2F88885
REFS = (0x6462750, 0x64624D0, 0x2F7FE90, 0x46E0CB0, 0x3D4F340, 0x6473F88, 0x64DF520)
OFFSETS = (38, 45, 52, 98, 223, 299, 305)
KINDS = (2, 2, 4, 4, 4, 2, 9)
EXPECTED = b"struct SpotInfo with 2 elements"
VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"
TRIPLE = "x86_64-unknown-linux-gnu"


def dest(body, start, i):
    return start + i + 4 + struct.unpack_from("<i", body, i)[0]


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = sections(data)
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        raw = data[rela["offset"]:rela["offset"] + rela["size"]]
        self.rel = {va: ptr for va, kind, ptr in struct.iter_unpack("<QQQ", raw) if kind == 8}

    def read(self, va, size):
        for s in self.sections:
            pos = va - s["address"]
            if 0 <= pos and pos + size <= s["size"]:
                offset = s["offset"] + pos
                return self.data[offset:offset + size]
        raise ValueError("unmapped reference")


def bindings(image, start, native):
    body = image.read(start, END - VA)
    refs = tuple(dest(body, start, i) for i in OFFSETS)
    if native:
        require(refs == REFS, "target reference")
    msg, vt, length, pair, time, loc, got = refs
    pointer = image.rel
    require(struct.unpack("<Q", image.read(msg + 8, 8))[0] == len(EXPECTED), "expected length")
    require(image.read(pointer[msg], len(EXPECTED)) == EXPECTED, "expected text")
    require(struct.unpack("<QQQ", image.read(vt, 24)) == (0, 16, 8), "expected vtable")
    method = pointer[vt + 24]
    panic = pointer[got]
    n, line, col = struct.unpack("<QII", image.read(loc + 8, 16))
    path = image.read(pointer[loc], n).decode()
    require(path.endswith("/src/de/value.rs") and (line, col) == (1096, 17), "overflow location")
    # Only the dependency suffix is retained from the local Cargo cache.
    if native:
        require((pointer[msg], method, pointer[loc], panic) ==
                (0x7937F0, 0x5C4F180, 0x4366E1, 0x1681DA0), "target dynamic slots")
    else:
        require("serde_core-1.0.228/" in path, "serde_core version")
        path = "serde_core-1.0.228/src/de/value.rs"
    invalid = image.read(length, 93 if native else 82)
    fmt = dest(invalid, length, 70 if native else 63)
    literal = b"\x0finvalid length \xc0\x0b, expected \xc0\x00"
    require(image.read(fmt, len(literal)) == literal, "invalid length formatter")
    helpers = []
    for va, text in ((pair, b"tuple struct SideMap"), (time, b"tuple struct Time")):
        code = image.read(va, 114)
        calls = [dest(code, va, i) for i in (35, 57, 79, 91, 101)]
        literal = b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"
        require(image.read(calls[3], len(literal)) == literal, "invalid type formatter")
        reporter = pointer[calls[0] + 24]
        stub = image.read(reporter, 25)
        label = dest(stub, reporter, 14)
        require(struct.unpack_from("<I", stub, 19)[0] == len(text)
                and image.read(label, len(text)) == text, "reader specialization")
        helpers.append(dict(expected=text.decode(), entry=va, sha256=digest(code),
                            refs=calls, reporter=reporter, label=label))
    return dict(refs=list(refs), text=EXPECTED.decode(), text_pointer=pointer[msg],
                vtable_method=method, method_sha256=digest(image.read(method, 23)),
                invalid_length_size=len(invalid), invalid_length_literal=fmt,
                invalid_length_sha256=digest(invalid), readers=helpers, panic=panic,
                location=[path, line, col])


def check_body(body, native, rows):
    require(len(body) == len(native) == END - VA, "extent")
    expected = [dict(offset=i, kind=k, width=4, addend=-4) for i, k in zip(OFFSETS, KINDS)]
    require(rows == expected, "object relocations")
    require(tuple(dest(native, VA, i) for i in OFFSETS) == REFS, "displacement")
    result = compare(body, native, rows)
    require(result["relocation_qualified"], "non-relocation mismatch")
    return result


def extract(release):
    from elftools.elf.elffile import ELFFile
    matches = []
    for obj in sorted((release / "deps").glob("assets_spot_bin-*node115_assets_spot_info-*.o")):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if "SpotInfo" not in sym.name or "visit_seq" not in sym.name or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "section")
                rows, labels = [], []
                for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    labels.append("anonymous Location" if label.startswith("anon.") else label)
                    rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                     width=4, addend=r["r_addend"]))
                matches.append((sec.data(), sym.name, rows, labels))
    (body, name, rows, labels), = matches
    linked = release / "assets_spot_bin"
    image = Image(linked.read_bytes())
    with linked.open("rb") as f:
        syms = ELFFile(f).get_section_by_name(".symtab")
        def value(name):
            sym, = syms.get_symbol_by_name(name)
            return sym["st_value"]
        start = value(name)
        info = bindings(image, start, False)
        addresses = {s["st_value"]: s.name for s in syms.iter_symbols() if s["st_size"]}
        for i, part in [(2, "invalid_length"), (3, "SideMap"), (4, "Time"), (6, "panic_const_add_overflow")]:
            addr = info["panic"] if i == 6 else info["refs"][i]
            require(part in addresses[addr], "linked function " + part)
            if i != 2:
                require(value(labels[i]) == addr, "link mismatch")
        require(compare(body, image.read(start, len(body)), rows)["relocation_qualified"], "linked body")
    return body, dict(symbol=name, labels=labels, relocations=rows, linked=info)


def audit(data, body, built):
    require(digest(data) == SHA and len(data) == 105896032, "wrong node")
    image = Image(data)
    _, fdes, _ = fde_extents(data)
    fde, = [f for f in fdes if f["start"] == VA and f["section"] == ".text"]
    require(fde["end"] == END, "FDE")
    native = image.read(VA, END - VA)
    comparison = check_body(body, native, built["relocations"])
    target = bindings(image, VA, True)
    require(target["method_sha256"] == built["linked"]["method_sha256"], "vtable method")
    return dict(sha256=SHA, toolchain=VERSION, fde=fde, target=target, built=built,
                compiled_sha256=digest(body), target_sha256=digest(native), comparison=comparison)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    binary, records = HERE / "body.bin", HERE / "records.json"
    if args.generate or args.rebuild:
        require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == VERSION,
                "compiler version")
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                            "--target", TRIPLE], cwd=HERE / "harness", check=True,
                           env=dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=temp))
            body, built = extract(Path(temp) / TRIPLE / "release")
    else:
        body = binary.read_bytes()
        built = json.loads(records.read_bytes())["built"]
    result = audit(data, body, built)
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.generate:
        binary.write_bytes(body)
        records.write_text(encoded)
    require(binary.read_bytes() == body and records.read_text() == encoded, "packet mismatch")
    print("0x2f88750..0x2f88885:", result["comparison"]["raw_equal_bytes"],
          "of 309 raw equal, 0 differences outside 7 object relocations")


if __name__ == "__main__":
    main()
