#!/usr/bin/env python3
"""Rust-side mutation controls for the GreetingHash rows: each wrong model must fail
greeting_hash_decode_emulation_115. The edited sources are restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
ABCI = ROOT / "src/bincode-fork/src/abci.rs"
SIG = ROOT / "src/bincode-fork/src/abci/normalized.rs"
HEAD = """                let head: ([u8; 32], M, M) = Decode::decode(d)?;
                let last = Decode::decode(d)?;
                let (first, left, right) = head;
"""
MUTS = {
    "maps fields decoded one by one (the earlier model)": [
        (ABCI, HEAD + """                Self::Maps {
                    first,
                    left,
                    right,
                    last,
                }
""", """                Self::Maps {
                    first: Decode::decode(d)?,
                    left: Decode::decode(d)?,
                    right: Decode::decode(d)?,
                    last: Decode::decode(d)?,
                }
""")],
    "hash and maps split into locals before the last hash": [
        (ABCI, HEAD, """                let (first, left, right): ([u8; 32], M, M) = Decode::decode(d)?;
                let last = Decode::decode(d)?;
""")],
    "last hash not read": [(ABCI, "                let last = Decode::decode(d)?;\n",
                            "                let last = [0u8; 32];\n")],
    "allowed variants 0..=3": [(ABCI, "type_name: \"GreetingHash\",\n                    allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },",
                                "type_name: \"GreetingHash\",\n                    allowed: &AllowedEnumVariants::Range { min: 0, max: 3 },")],
    "signature map keeps the first of equal keys": [(SIG, "                std::mem::swap(later, kept);\n", "")],
    "signature map: tree from 64 rows": [(SIG, "if rows.len() > 64 {", "if rows.len() >= 64 {")],
    "signature map: ring not shrunk": [(SIG, "            rows.shrink_to_fit();\n", "")],
}
originals = {ABCI: ABCI.read_text(), SIG: SIG.read_text()}
survivors = []
try:
    for name, edits in MUTS.items():
        texts = dict(originals)
        for path, a, b in edits:
            assert texts[path].count(a) == 1, (name, a)
            texts[path] = texts[path].replace(a, b)
        for path, text in texts.items():
            path.write_text(text)
        r = subprocess.run(["cargo", "test", "--offline", "--test", "greeting_hash_decode_emulation_115"],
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
