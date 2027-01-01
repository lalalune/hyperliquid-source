#!/usr/bin/env python3
"""Rust-side mutation controls for the signed-reader rows: each edit of src/bincode-fork/src/de.rs must fail
signed_reader_emulation_115. Every occurrence of the edited text is changed; de.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/de.rs"
orig = p.read_text()
muts = {
    "signed fast path needs ten bytes": (
        "fn read_varint_signed_u64(&mut self) -> Result<u64, DecodeError> {\n"
        "        if let Some(slice) = self.reader.peek_slice() {\n            let slow = slice.len() <= 8;",
        "fn read_varint_signed_u64(&mut self) -> Result<u64, DecodeError> {\n"
        "        if let Some(slice) = self.reader.peek_slice() {\n            let slow = slice.len() <= 9;"),
    "signed fast rejection reports the slow path's expected type": (
        "IntegerType::I64\n                            } else {\n                                IntegerType::I32",
        "IntegerType::I64\n                            } else {\n                                IntegerType::I64"),
    "short payload leaves the marker unread": (
        "(\n                                usize::from(slow),\n                                Err(DecodeError::UnexpectedEnd {",
        "(\n                                0,\n                                Err(DecodeError::UnexpectedEnd {"),
    "ZigZag sign mask 1 -> 3": (
        "((u >> 1) as i64) ^ -((u & 1) as i64)",
        "((u >> 1) as i64) ^ -((u & 3) as i64)"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) >= 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "signed_reader_emulation_115"],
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
