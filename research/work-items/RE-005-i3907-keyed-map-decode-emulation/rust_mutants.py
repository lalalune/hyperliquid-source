#!/usr/bin/env python3
"""Rust-side mutation controls for the keyed-map rows: each wrong model must fail
keyed_map_decode_emulation_115. The edited sources are restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SIG = ROOT / "src/bincode-fork/src/abci/normalized.rs"
U64 = ROOT / "src/bincode-fork/src/de/heartbeat/rows.rs"
MUTS = {
    "signature map keeps the first of equal keys": [
        (SIG, "                std::mem::swap(later, kept);\n", "")],
    "validator map keeps the first of equal keys": [
        (U64, "        std::mem::swap(later, kept);\n", "")],
    "signature map: tree from 64 rows": [(SIG, "if rows.len() > 64 {", "if rows.len() >= 64 {")],
    "validator map: tree from 66 rows": [(U64, "if rows.len() > 64 {", "if rows.len() > 65 {")],
    "signature map: unstable sort": [(SIG, "rows.sort_by(|a, b|", "rows.sort_unstable_by(|a, b|")],
    "validator map: unstable sort": [(U64, "rows.sort_by(|a, b|", "rows.sort_unstable_by(|a, b|")],
    "signature map: ring not shrunk": [(SIG, "            rows.shrink_to_fit();\n", "")],
    "validator map: ring not shrunk": [(U64, "            rows.shrink_to_fit();\n", "")],
    "signature map: tree inserts one row at a time": [
        (SIG, "Self::Large(rows.into_iter().collect())",
         "Self::Large({ let mut t = BTreeMap::new(); for (k, v) in rows { t.insert(k, v); } t })")],
}
originals = {SIG: SIG.read_text(), U64: U64.read_text()}
survivors = []
try:
    for name, edits in MUTS.items():
        texts = dict(originals)
        for path, a, b in edits:
            assert texts[path].count(a) == 1, (name, a)
            texts[path] = texts[path].replace(a, b)
        for path, text in texts.items():
            path.write_text(text)
        r = subprocess.run(["cargo", "test", "--offline", "--test", "keyed_map_decode_emulation_115"],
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
