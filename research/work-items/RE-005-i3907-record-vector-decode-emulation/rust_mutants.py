#!/usr/bin/env python3
"""Rust-side mutation controls for the record-vector rows: each edit of src/bincode-fork/src/de.rs must fail
record_vector_decode_emulation_115. de.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/de.rs"
orig = p.read_text()
CLAIM = "    let len = decoder.read_vector_len()?;\n    decoder.claim_items(len, charge)?;\n"
REFUND = "        decoder.unclaim_bytes_read(charge);\n        vec.push(read(decoder)?);\n"
muts = {
    "no up-front slot claim and no refund": [
        (CLAIM, "    let len = decoder.read_vector_len()?;\n"),
        (REFUND, "        vec.push(read(decoder)?);\n")],
    "no per-element refund": [(REFUND, "        vec.push(read(decoder)?);\n")],
    "up-front claim charged at the element's own size minus one": [
        (CLAIM, "    let len = decoder.read_vector_len()?;\n    decoder.claim_items(len, charge - 1)?;\n"),
        (REFUND, "        decoder.unclaim_bytes_read(charge - 1);\n        vec.push(read(decoder)?);\n")],
    "preallocation bound halved": [
        (".map_or(0, |max_items| len.min(max_items));", ".map_or(0, |max_items| len.min(max_items / 2));")],
}
survivors = []
try:
    for name, edits in muts.items():
        text = orig
        for a, b in edits:
            assert text.count(a) == 1, (name, a)
            text = text.replace(a, b)
        p.write_text(text)
        r = subprocess.run(["cargo", "test", "--offline", "--test", "record_vector_decode_emulation_115"],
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
