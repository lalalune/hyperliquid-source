#!/usr/bin/env python3
"""Rust-side mutation controls for the 0x5826dc0 rows: each edit of src/bincode-fork/src/enc.rs must fail
deque_encoder_emulation_115. enc.rs is restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/enc.rs"
orig = p.read_text()
muts = {
    "exact reserve instead of amortized growth": (
        "            .try_reserve(bytes.len())\n",
        "            .try_reserve_exact(bytes.len())\n"),
    "u64 marker and payload in one write": (
        "            self.writer.write(&[253])?;\n            let n = v as u64;\n            match self.config.endian() {\n                Endian::Little => self.writer.write(&n.to_le_bytes()),",
        "            let n = v as u64;\n            match self.config.endian() {\n                Endian::Little => { let mut b = vec![253u8]; b.extend_from_slice(&n.to_le_bytes()); self.writer.write(&b) }"),
    "byte array written one byte at a time": (
        "        // #115 0x24e896b checks the entire 20-byte address before advancing.\n        encoder.write_bytes(items)\n",
        "        for b in items { encoder.write_u8(*b)?; }\n        Ok(())\n"),
    "ring slices in the wrong order": (
        "for VecDeque<T> {\n    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {\n        encoder.write_usize(self.len())?;\n        for item in self {\n",
        "for VecDeque<T> {\n    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {\n        encoder.write_usize(self.len())?;\n        let (a, b) = self.as_slices();\n        for item in b.iter().chain(a) {\n"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) == 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "deque_encoder_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "work/target-i3907")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked" in line or line.startswith("error")][:3])
        if r.stdout: r.stdout += "\n"
        print(name, "->", __import__('re').sub(r" \(\d+\)", "", r.stdout.strip()).replace("\n", " | ")[:300])
        if "FAILED" not in r.stdout:
            survivors.append(name)
finally:
    p.write_text(orig)
print("killed %d of %d Rust mutants" % (len(muts) - len(survivors), len(muts)))
sys.exit(1 if survivors else 0)
