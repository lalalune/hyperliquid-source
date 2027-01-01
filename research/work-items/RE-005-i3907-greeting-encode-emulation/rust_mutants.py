#!/usr/bin/env python3
"""Rust-side mutation controls for the AbciStreamGreeting encoder rows: each wrong model must make
greeting_encode_emulation_115 fail at run time (a compile error does not count). The edited sources are
restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
ABCI = ROOT / "src/bincode-fork/src/abci.rs"
ENC = ROOT / "src/bincode-fork/src/enc.rs"
MUTS = {
    "Kind1 fields written in memory order (+8, +0x10, +0x18)": [
        (ABCI, """                e.write_u64(*at_18)?;
                e.write_u64(*at_8)?;
                e.write_u64(*at_10)""", """                e.write_u64(*at_8)?;
                e.write_u64(*at_10)?;
                e.write_u64(*at_18)""")],
    "Fixed: an array length before the three records": [
        (ABCI, """                e.write_u32(2)?;
                // #115""", """                e.write_u32(2)?;
                e.write_u64(3)?;
                // #115""")],
    "Fixed: the byte array before the two fields": [
        (ABCI, """        self.fields[0].encode(e)?;
        self.fields[1].encode(e)?;
        e.write_bytes(&self.bytes)""", """        e.write_bytes(&self.bytes)?;
        self.fields[0].encode(e)?;
        self.fields[1].encode(e)""")],
    "maps: the first of repeated keys kept": [
        (ABCI, "        std::mem::swap(later, kept);\n", "")],
    "Vec writer reserves exactly what each write needs": [
        (ENC, """            .try_reserve(bytes.len())
            .map_err(|_| EncodeError::Other("allocation failed"))?;""", """            .try_reserve_exact(bytes.len())
            .map_err(|_| EncodeError::Other("allocation failed"))?;""")],
}
originals = {ABCI: ABCI.read_text(), ENC: ENC.read_text()}
survivors = []
try:
    for name, edits in MUTS.items():
        texts = dict(originals)
        for path, a, b in edits:
            assert texts[path].count(a) == 1, (name, a)
            texts[path] = texts[path].replace(a, b)
        for path, text in texts.items():
            path.write_text(text)
        r = subprocess.run(["cargo", "test", "--offline", "--test", "greeting_encode_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "work/target")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked at" in line or line.startswith("error")][:2])
        if r.stdout: r.stdout += "\n"
        print(name, "->", r.stdout.strip().replace("\n", " | ")[:200])
        if "panicked at" not in r.stdout:
            survivors.append(name)
finally:
    for path, text in originals.items():
        path.write_text(text)
print("killed %d of %d Rust mutants" % (len(MUTS) - len(survivors), len(MUTS)))
sys.exit(1 if survivors else 0)
