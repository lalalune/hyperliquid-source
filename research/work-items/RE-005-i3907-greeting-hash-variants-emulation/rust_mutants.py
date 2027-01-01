#!/usr/bin/env python3
"""Rust-side mutation controls for the GreetingHash variant 0 and 2 rows: each wrong model must fail
greeting_hash_variants_emulation_115. The edited sources are restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
ABCI = ROOT / "src/bincode-fork/src/abci.rs"
DE = ROOT / "src/bincode-fork/src/de.rs"
HEAD = """                let head: ([u8; 32], Vec<BlockSignature>, Vec<BlockSignature>) =
                    Decode::decode(d)?;
                let last = Decode::decode(d)?;
                let (first, left, right) = head;
                Self::Signatures {
                    first,
                    left,
                    right,
                    last,
                }
"""
MUTS = {
    "signature fields decoded one by one (the earlier model)": [
        (ABCI, HEAD, """                Self::Signatures {
                    first: Decode::decode(d)?,
                    left: Decode::decode(d)?,
                    right: Decode::decode(d)?,
                    last: Decode::decode(d)?,
                }
""")],
    "hash and vectors split into locals before the last hash": [
        (ABCI, """                let head: ([u8; 32], Vec<BlockSignature>, Vec<BlockSignature>) =
                    Decode::decode(d)?;
                let last = Decode::decode(d)?;
                let (first, left, right) = head;
""", """                let (first, left, right): ([u8; 32], Vec<BlockSignature>, Vec<BlockSignature>) =
                    Decode::decode(d)?;
                let last = Decode::decode(d)?;
""")],
    "fixed: only two records read": [
        (ABCI, """                Record::decode(d)?,
                Record::decode(d)?,
                Record::decode(d)?,
            ])),""", """                Record::decode(d)?,
                Record::decode(d)?,
                Record { bytes: [0; 2048], fields: [0; 2] },
            ])),""")],
    "record fields read with the u64 diagnostic": [
        (DE, "let fields = [decoder.read_usize()? as u64, decoder.read_usize()? as u64];",
         "let fields = [decoder.read_u64()?, decoder.read_u64()?];")],
    "signature limbs claimed as one group of eight": [
        (DE, "for group in limbs.chunks_exact_mut(4) {\n            decoder.claim_container_read::<u64>(4)?;",
         "for group in limbs.chunks_exact_mut(8) {\n            decoder.claim_container_read::<u64>(8)?;")],
    "vector preallocation one element larger": [
        (DE, ".map_or(0, |max_items| len.min(max_items));", ".map_or(0, |max_items| len.min(max_items + 1));")],
}
originals = {ABCI: ABCI.read_text(), DE: DE.read_text()}
survivors = []
try:
    for name, edits in MUTS.items():
        texts = dict(originals)
        for path, a, b in edits:
            assert texts[path].count(a) == 1, (name, a)
            texts[path] = texts[path].replace(a, b)
        for path, text in texts.items():
            path.write_text(text)
        r = subprocess.run(["cargo", "test", "--offline", "--test", "greeting_hash_variants_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "work/target")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked at" in line or line.startswith("error")][:2])
        if r.stdout: r.stdout += "\n"
        print(name, "->", r.stdout.strip().replace("\n", " | ")[:200])
        if "FAILED" not in r.stdout and "error" not in r.stdout:
            survivors.append(name)
finally:
    for path, text in originals.items():
        path.write_text(text)
print("killed %d of %d Rust mutants" % (len(MUTS) - len(survivors), len(MUTS)))
sys.exit(1 if survivors else 0)
