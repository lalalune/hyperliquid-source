"""Cross-compile the pre-existing #115 UserState probe and recheck its entire ELF function."""
import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

from compare import BASE, DIFFS, ROW, TARGET, code, load_image, sha

TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
ROW_PACKET = BASE / "RE-001-node115-l1-ust-row"


def build(d):
    templates = BASE / "RE-002-node115-elf-json-struct-readers"
    reader = BASE / "RE-002-node115-serde-user-abstraction/probe/src/main.rs"
    p = d / "probe"
    d.mkdir()
    shutil.copytree(templates / "src", p / "src")
    shutil.copyfile(templates / "Cargo.lock", p / "Cargo.lock")
    manifest = (templates / "Cargo.toml").read_text()
    manifest = manifest.replace("../../../src/", str(Path("src").resolve()) + "/")
    sm = "RE-002-node115-elf-json-small-map"
    manifest = manifest.replace("../" + sm, str((BASE / sm).resolve()))
    (p / "Cargo.toml").write_text(manifest)
    enum = "\n".join(reader.read_text().splitlines()[4:17])
    second = p / "src/second.rs"
    anchor = "crate::capture::readers! {"
    text = second.read_text().replace(anchor, anchor + "\n    at_40630d0::UserState;")
    second.write_text(text + "\n" + enum + "\n" + (ROW_PACKET / "row.rs").read_text())
    env = dict(os.environ, CARGO_BUILD_JOBS="1", RUSTFLAGS="-Csymbol-mangling-version=v0",
               CARGO_INCREMENTAL="0")
    subprocess.run([
        "cargo", "+1.95.0", "rustc", "-j1", "--target", TARGET_TRIPLE,
        "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
        "--target-dir", str(d / "target"), "--features", "second", "--",
        "-Ccodegen-units=16", "-Csave-temps", "-Clinker=true",
    ], env=env, check=True)


def extract(d):
    deps = d / "target" / TARGET_TRIPLE / "release/deps"
    for obj in deps.glob("json_struct_readers-*.json_struct_readers.*.rcgu.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if not ("40630d0" in symbol.name and "deserialize_struct" in symbol.name
                        and "7StrRead" in symbol.name
                        and symbol["st_info"]["type"] == "STT_FUNC"):
                    continue
                sec = elf.get_section(symbol["st_shndx"])
                assert symbol["st_size"] == sec.data_size and symbol["st_value"] == 0
                rel = elf.get_section_by_name(".rela" + sec.name)
                assert rel["sh_info"] == symbol["st_shndx"]
                yield sec.data(), sorted((r["r_offset"], r["r_info_type"], r["r_addend"])
                                         for r in rel.iter_relocations())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=Path)
    parser.add_argument("--existing", action="store_true")
    args = parser.parse_args()
    d = args.work.resolve()
    if not args.existing:
        build(d)
    image = load_image()
    (binary, relocs), = extract(d)
    dst = code(image, ROW)
    row, = [r for r in json.loads((ROW_PACKET / "windows.json").read_bytes())["records"]
            if r["start"] == ROW]
    assert sha(binary) == row["source_body_sha256"]
    assert relocs == [(r["offset"], r["type"], r["addend"]) for r in row["relocations"]]
    mask = {offset+i for offset, _, _ in relocs for i in range(4)}
    differences = [i for i, (a, b) in enumerate(zip(binary, dst, strict=True))
                   if i not in mask and a != b]
    assert differences == DIFFS
    print("RE-010-i3919-pair23-B-residuals", TARGET)
    print(hex(ROW), TARGET_TRIPLE, len(binary), sha(binary), "relocations", len(relocs))
    print("non_relocation_difference_offsets", *differences)


if __name__ == "__main__":
    main()
