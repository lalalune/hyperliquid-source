#!/usr/bin/env python3
"""Rust-side mutation controls for the byte-order varint rows: each edit of src/bincode-fork/src/enc.rs must fail
ordered_varint_emulation_115. enc.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/enc.rs"
orig = p.read_text()
muts = {
    "big-endian u16 payload written little-endian": (
        "            let n = v as u16;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_be_bytes()),",
        "            let n = v as u16;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_le_bytes()),"),
    "big-endian u32 payload written little-endian": (
        "            let n = v as u32;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_be_bytes()),",
        "            let n = v as u32;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_le_bytes()),"),
    "big-endian u64 payload written little-endian": (
        "            let n = v as u64;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_be_bytes()),",
        "            let n = v as u64;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),\n                Endian::Big => self.writer.write(&n.to_le_bytes()),"),
    "exact reserve instead of amortized growth": (
        "            .try_reserve(bytes.len())\n",
        "            .try_reserve_exact(bytes.len())\n"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) == 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "ordered_varint_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "work/target-i3907")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked" in line or line.startswith("error")][:3])
        if r.stdout: r.stdout += "\n"
        print(name, "->", re.sub(r" \(\d+\)", "", r.stdout.strip()).replace("\n", " | ")[:300])
        if "FAILED" not in r.stdout and "error" not in r.stdout:
            survivors.append(name)
finally:
    p.write_text(orig)
print("killed %d of %d Rust mutants" % (len(muts) - len(survivors), len(muts)))
sys.exit(1 if survivors else 0)
