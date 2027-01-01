#!/usr/bin/env python3
"""Rust-side mutation controls for the record-decoder rows: each edit of src/bincode-fork/src/de.rs must fail
record_decoder_emulation_115. Every occurrence of the edited text is changed; de.rs is restored afterwards."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/de.rs"
orig = p.read_text()
muts = {
    "signature reserves all eight limbs at once": (
        "        for group in limbs.chunks_exact_mut(4) {\n            decoder.claim_container_read::<u64>(4)?;\n",
        "        decoder.claim_container_read::<u64>(8)?;\n        for group in limbs.chunks_exact_mut(4) {\n"),
    "limbs are not refunded before each u64 read": (
        "                decoder.unclaim_bytes_read(8);\n                *word = decoder.read_u64()?;\n",
        "                *word = decoder.read_u64()?;\n"),
    "recovery byte read without a budget charge": (
        "            recovery: decoder.read_u8()?,\n",
        "            recovery: {\n                let mut b = [0u8; 1];\n                decoder.reader_mut().read(&mut b)?;\n"
        "                b[0]\n            },\n"),
    "four-word group charged after its limbs": (
        "            decoder.claim_container_read::<u64>(4)?;\n            for word in group {\n"
        "                decoder.unclaim_bytes_read(8);\n                *word = decoder.read_u64()?;\n            }\n",
        "            for word in group {\n                *word = decoder.read_u64()?;\n                decoder.unclaim_bytes_read(8);\n"
        "            }\n            decoder.claim_container_read::<u64>(4)?;\n"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) >= 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "record_decoder_emulation_115"],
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
