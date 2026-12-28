#!/usr/bin/env python3
"""Negative controls for the 0x5373ab0 probe: rebuild edited copies of probe/ and print the size of
Votes::quorum and, at equal size, the bytes equal to #115 outside the relocation fields of records.json.
Only the captured binary's bytes are read."""
import json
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
START, SIZE = 0x5373ab0, 900
PAD = ("r1000!(a); r1000!(a); r1000!(a); r1000!(a); a", "r1!(a); a")
NOSORT = ("pub fn sort_digests(v: &mut Vec<Digest>) { v.sort() }", "pub fn sort_digests(v: &mut Vec<Digest>) { v.reverse() }")
CASES = (
    ("recipe (codegen-units 4)", "4", None, None),
    ("codegen-units 3", "3", None, None),
    ("codegen-units 5", "5", None, None),
    ("module ua not padded", "4", ("src/lib.rs", PAD), None),
    ("no upstream driftsort<Digest>", "4", ("base/src/lib.rs", NOSORT), None),
)


def target():
    elf = ELFFile(open(TARGET, "rb"))
    text = elf.get_section_by_name(".text")
    return text.data()[START - text["sh_addr"]:][:SIZE]


def main():
    want = target()
    rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))["records"][0]
    masked = set()
    for row in rec["relocations"]:
        masked.update(range(row["offset"], row["offset"] + row["width"]))
    with tempfile.TemporaryDirectory(prefix="votes-quorum-cases-") as tmp:
        for name, cgu, edit, _ in CASES:
            work = Path(tmp) / "probe"
            shutil.rmtree(work, ignore_errors=True)
            shutil.copytree(PACKET / "probe", work)
            if edit:
                path, (old, new) = work / edit[0], edit[1]
                text = path.read_text(encoding="utf-8")
                assert old in text, name
                path.write_text(text.replace(old, new), encoding="utf-8")
            env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "t"), CARGO_INCREMENTAL="0",
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=cgu)
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--quiet",
                            "--manifest-path", str(work / "Cargo.toml")], check=True, env=env,
                           stderr=subprocess.DEVNULL)
            elf = ELFFile(open(Path(tmp) / "t/release/libvotes_quorum_ab0_probe.so", "rb"))
            sym = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if "6quorum17h" in s.name and s["st_size"]][0]
            text = elf.get_section_by_name(".text")
            code = text.data()[sym["st_value"] - text["sh_addr"]:][:sym["st_size"]]
            if len(code) == SIZE:
                equal = sum(a == b for i, (a, b) in enumerate(zip(code, want)) if i not in masked)
                print("%-32s %4d bytes, %3d of %d equal outside the relocation fields" % (
                    name, len(code), equal, SIZE - len(masked)))
            else:
                print("%-32s %4d bytes (target %d)" % (name, len(code), SIZE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
