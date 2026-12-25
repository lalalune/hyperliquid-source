#!/usr/bin/env python3
"""Negative controls for the 0x2bdf210 probe: rebuild edited copies of probe/ and print the wrapper's size and the
number of bytes equal to #115 outside the call field (+81..+85). Only the captured binary's bytes are read."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
FLAG_FIRST = ("        let a = &s.a;\n        let b = &s.b;\n        let flag = s.flag;\n",
              "        let flag = s.flag;\n        let a = &s.a;\n        let b = &s.b;\n")
CASES = (
    ("recipe (codegen-units 4)", None, None),
    ("codegen-units 2", ("codegen-units = 4", "codegen-units = 2"), None),
    ("codegen-units 5", ("codegen-units = 4", "codegen-units = 5"), None),
    ("flag copied before the borrows", None, FLAG_FIRST),
    ("&State receiver", None, ("pub fn wrapper(s: &mut State)", "pub fn wrapper(s: &State)")),
)


def target():
    elf = ELFFile(open(TARGET, "rb"))
    text = elf.get_section_by_name(".text")
    return text.data()[0x2bdf210 - text["sh_addr"]:][:94]


def main():
    want = target()
    with tempfile.TemporaryDirectory(prefix="dex-par-collect-cases-") as tmp:
        for name, toml, src in CASES:
            work = Path(tmp) / "probe"
            shutil.rmtree(work, ignore_errors=True)
            shutil.copytree(PACKET / "probe", work)
            manifest = (work / "Cargo.toml").read_text().replace("../../../../src/", str(ROOT / "src") + "/")
            if toml:
                manifest = manifest.replace(*toml)
            (work / "Cargo.toml").write_text(manifest)
            if src:
                main_rs = (work / "src/main.rs").read_text()
                assert src[0] in main_rs, name
                (work / "src/main.rs").write_text(main_rs.replace(*src))
            env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "t"), CARGO_INCREMENTAL="0")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--quiet",
                            "--manifest-path", str(work / "Cargo.toml")], check=True, env=env,
                           stderr=subprocess.DEVNULL)
            elf = ELFFile(open(Path(tmp) / "t/release/dex_par_collect_probe", "rb"))
            sym = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if "3dex7wrapper17h" in s.name][0]
            text = elf.get_section_by_name(".text")
            code = text.data()[sym["st_value"] - text["sh_addr"]:][:sym["st_size"]]
            equal = sum(a == b for i, (a, b) in enumerate(zip(code, want)) if not 81 <= i < 85)
            print("%-32s %3d bytes, %2d of 90 equal outside +81..+85" % (name, len(code), equal))
    return 0


if __name__ == "__main__":
    sys.exit(main())
