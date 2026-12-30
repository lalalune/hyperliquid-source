"""Compile the shared Rust read boundary twice. No probe or node execution."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from verify import HERE, ROOT, MESSAGE, reproduce, require, verify


def role(symbol, obj):
    if symbol.name:
        for name, key in [("unwrap_failed", "unwrap_failed"), ("_Unwind_Resume", "resume"),
                          ("panic_in_cleanup", "panic_in_cleanup")]:
            if name in symbol.name:
                return key
    else:
        section = obj.get_section(symbol["st_shndx"])
        if "4load17h" in section.name:
            return "reader"
        data = section.data()
        if data == MESSAGE:
            return "message"
        if data == struct.pack("<QQQQ", 0, 8, 8, 0):
            return "debug"
        # Separate track_caller locations on the same line of probe/src/main.rs.
        if len(data) == 24 and data[:16] == struct.pack("<QQ", 0, len("src/main.rs")):
            line, column = struct.unpack_from("<II", data, 16)
            expression = (HERE / "probe/src/main.rs").read_text(encoding="utf-8").splitlines()[line - 1][column - 1:]
            if expression.startswith("load("):
                return "reader_site"
            if expression.startswith("into_state("):
                return "unwrap_site"
    raise ValueError("unrecognized symbol " + symbol.name)


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target-dir", str(out), "--manifest-path", str(HERE / "probe/Cargo.toml")],
                   check=True, cwd=ROOT, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                                                  CARGO_BUILD_JOBS="6"))
    results = []
    for path in (out / "release/deps").glob("node115_abci_restore_probe-*.node115_abci_restore_probe.*.rcgu.o"):
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            obj = ELFFile(stream)
            require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "ELF type")
            symbols = obj.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or "8restored17h" not in sym.name:
                    continue
                text = obj.get_section(sym["st_shndx"])
                require(sym["st_size"] == text.data_size and sym["st_value"] == 0, "extent")
                rela, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"
                         and s["sh_info"] == sym["st_shndx"]]
                table = obj.get_section(rela["sh_link"])
                rows = [dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                             width=4, role=role(table.get_symbol(r["r_info_sym"]), obj))
                        for r in rela.iter_relocations()]
                results.append((text.data(), rows))
    result, = results
    return result


if __name__ == "__main__":
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == "rustc 1.95.0 (59807616e 2026-04-14)", compiler)
    print(compiler, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        require(first == build(Path(tmp) / "two"), "two builds differ")
    source, rows = first
    records, linked = reproduce(source, rows)
    files = {"source.bin": source, "linked.bin": linked,
             "records.json": (json.dumps(records, indent=2) + "\n").encode()}
    for name, data in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    verify()
