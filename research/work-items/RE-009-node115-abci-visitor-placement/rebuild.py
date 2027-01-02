"""Recover each addressable Display method and its actual PC32 string reference."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from verify import GROUPS, HERE, ROOT, digest, reproduce, require, verify


def extract(obj):
    require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "ELF type")
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] != "STT_FUNC" or "..expected.." not in sym.name:
            continue
        code = obj.get_section(sym["st_shndx"])
        require(sym["st_size"] == code.data_size == 25 and sym["st_value"] == 0, "extent")
        rela, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"
                 and s["sh_info"] == sym["st_shndx"]]
        field, = rela.iter_relocations()
        ref = obj.get_section(rela["sh_link"]).get_symbol(field["r_info_sym"])
        section = obj.get_section(ref["st_shndx"])
        require(section.name.startswith(".rodata."), "literal symbol")
        # LLVM packs both 32-byte policy strings into a single section.
        offset = ref["st_value"]
        length = struct.unpack_from("<I", code.data(), 19)[0]
        require(code.data()[18] == 0xba and offset + length <= section.data_size, "string span")
        literal = section.data()[offset:offset+length].decode("ascii")
        name = literal.split()[-1]
        require(f"..expected..{name}$u20$as$u20$core..fmt..Display" in sym.name, "wrong method")
        yield literal, code.data(), dict(offset=field["r_offset"], kind=field["r_info_type"],
                                         width=4, addend=field["r_addend"])


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target-dir", str(out), "--manifest-path", str(HERE / "probe/Cargo.toml")],
                   check=True, cwd=ROOT, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                                                  CARGO_BUILD_JOBS="6"))
    objects = {}
    for path in sorted((out / "release/deps").glob("node115_abci_visitor_probe-*.node115_abci_visitor_probe.*.rcgu.o")):
        with path.open("rb") as stream:
            if stream.read(4) == b"\x7fELF":
                for text, code, field in extract(ELFFile(stream)):
                    require(text not in objects, "duplicate diagnostic")
                    objects[text] = code, field
    require(objects.keys() == GROUPS.keys(), "incomplete probe")
    units = {}
    source = bytearray()
    for text in GROUPS:
        code, field = objects[text]
        units[text] = dict(offset=len(source), sha256=digest(code), relocations=[field])
        source.extend(code)
    return units, source


if __name__ == "__main__":
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == "rustc 1.95.0 (59807616e 2026-04-14)", compiler)
    print(compiler, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        require(first == build(Path(tmp) / "two"), "two builds differ")
    units, source = first
    records, linked = reproduce(units, source)
    files = {"source.bin": source, "linked.bin": linked,
             "records.json": (json.dumps(records, indent=2) + "\n").encode()}
    for name, data in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    verify()
