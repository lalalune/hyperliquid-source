#!/usr/bin/env python3
"""Rust-side mutation controls for the array encoder rows: each edit of src/bincode-fork/src/enc.rs must fail
array_encoder_emulation_115. enc.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/enc.rs"
orig = p.read_text()
muts = {
    "byte array written one element at a time": (
        "        encoder.write_bytes(items)\n",
        "        for item in items {\n            encoder.write_u8(*item)?;\n        }\n        Ok(())\n"),
    "size counter saturates instead of refusing the add": (
        "            .checked_add(bytes.len() as u64)\n            .ok_or(EncodeError::Other(\"size overflow\"))?;\n",
        "            .saturating_add(bytes.len() as u64);\n"),
    "fixed array prefixed with its length": (
        "        T::encode_array(self, encoder)\n",
        "        encoder.write_usize(N)?;\n        T::encode_array(self, encoder)\n"),
    "exact reserve instead of amortized growth": (
        "            .try_reserve(bytes.len())\n",
        "            .try_reserve_exact(bytes.len())\n"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) == 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "array_encoder_emulation_115"],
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
