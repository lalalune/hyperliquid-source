#!/usr/bin/env python3
"""Rust-side mutation controls for the decoder-leaf rows: each edit of src/bincode-fork/src/de.rs must fail
leaf_decoder_emulation_115. Every occurrence of the edited text is changed; de.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/de.rs"
orig = p.read_text()
muts = {
    "budget stored only when within the limit": (
        "            self.bytes_read = next;\n            if next > limit {\n"
        "                return Err(DecodeError::LimitExceeded);\n            }\n",
        "            if next > limit {\n                return Err(DecodeError::LimitExceeded);\n            }\n"
        "            self.bytes_read = next;\n"),
    "u64/usize fast path reports the slow path's expected type": (
        "expected: if slow { expected_slow } else { expected_fast },",
        "expected: expected_slow,"),
    "u32 fast path needs six bytes": (
        "let slow = slice.len() <= 4;",
        "let slow = slice.len() <= 5;"),
    "byte array read one byte at a time": (
        "decoder.reader_mut().read(&mut bytes)?;",
        "for b in bytes.iter_mut() {\n            *b = decoder.read_u8()?;\n        }"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) >= 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "leaf_decoder_emulation_115"],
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
