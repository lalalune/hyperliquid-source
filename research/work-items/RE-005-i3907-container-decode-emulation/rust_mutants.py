#!/usr/bin/env python3
"""Rust-side mutation controls for the container rows: each edit of src/bincode-fork/src/de.rs must fail
container_decode_emulation_115. Run from the repository root; de.rs is restored afterwards."""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
p = ROOT / "src/bincode-fork/src/de.rs"
orig = p.read_text()
muts = {
 "slice check before charge": ("        let len = self.read_vector_len()?;\n        self.claim_bytes_read(len)?;\n        if let Some(remaining) = self.reader.remaining_len()\n            && remaining < len\n        {\n            return Err(DecodeError::InvalidBytesLength);\n        }\n",
   "        let len = self.read_vector_len()?;\n        if let Some(remaining) = self.reader.remaining_len()\n            && remaining < len\n        {\n            return Err(DecodeError::InvalidBytesLength);\n        }\n        self.claim_bytes_read(len)?;\n"),
 "container charge stored only when within limit": ("            self.bytes_read = next;\n            if next > limit {\n                return Err(DecodeError::LimitExceeded);\n            }\n        }\n        Ok(())\n    }\n\n    /// Refund", "            if next > limit {\n                return Err(DecodeError::LimitExceeded);\n            }\n            self.bytes_read = next;\n        }\n        Ok(())\n    }\n\n    /// Refund"),
 "no per-element refund": ("    for _ in 0..len {\n        decoder.unclaim_bytes_read(charge);\n        vec.push(read(decoder)?);", "    for _ in 0..len {\n        vec.push(read(decoder)?);"),
 "preallocation 2 MiB": ("pub const MAX_PREALLOCATION_SIZE: usize = 1024 * 1024;", "pub const MAX_PREALLOCATION_SIZE: usize = 2 * 1024 * 1024;"),
}
survivors = []
try:
    for name, (a, b) in muts.items():
        assert orig.count(a) == 1, name
        p.write_text(orig.replace(a, b))
        r = subprocess.run(["cargo", "test", "--offline", "--test", "container_decode_emulation_115"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           cwd=ROOT / "src/bincode-fork", env={**__import__("os").environ, "CARGO_TARGET_DIR": str(ROOT / "work/target-i3907")})
        r.stdout = "\n".join([line for line in r.stdout.splitlines()
                              if line.startswith("test result") or "panicked" in line][:3])
        if r.stdout: r.stdout += "\n"
        print(name, "->", r.stdout.strip().replace("\n", " | ")[:300])
        if "FAILED" not in r.stdout:
            survivors.append(name)
finally:
    p.write_text(orig)
print("killed %d of %d Rust mutants" % (len(muts) - len(survivors), len(muts)))
sys.exit(1 if survivors else 0)
