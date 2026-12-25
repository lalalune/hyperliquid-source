#!/usr/bin/env python3
"""Rust-side mutation controls for the block-header rows. Each edit of one crate must fail its
block_header_emulation_115 test; the source file is restored afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
FORK, CONTAINER = "bincode-fork/src/de.rs", "node115-bincode-container-codec/src/lib.rs"
MUTANTS = (
    (FORK, "extended nanoseconds in second 58 instead of 59", "second_of_day % 60 != 59", "second_of_day % 60 != 58"),
    (FORK, "nanoseconds bound one too high", "nanoseconds >= 2_000_000_000", "nanoseconds > 2_000_000_000"),
    (FORK, "day division truncates", "seconds.div_euclid(86_400) + 719_163", "seconds / 86_400 + 719_163"),
    (FORK, "timeout votes claim 96 bytes each", "votes: decode_elements(decoder, 104)?", "votes: decode_elements(decoder, 96)?"),
    (CONTAINER, "hash vector freed before the certificates (the order on main before this packet)",
     "    pub timed: Option<CertificateMap<TimedTail>>,\n    pub prefix: ParentPrefix,\n",
     "    pub timed: Option<CertificateMap<TimedTail>>,\n"),
    (CONTAINER, "ring up to 63 rows", "if rows.len() <= 64 {", "if rows.len() < 64 {"),
    (CONTAINER, "last admitted second one too low", "..8_210_266_876_800)", "..8_210_266_876_799)"),
    (CONTAINER, "first of two equal signers survives",
     "        if later.0 == earlier.0 {\n            core::mem::swap(later, earlier);", "        if later.0 == earlier.0 {"),
)
survivors = []
for path, name, a, b in MUTANTS:
    source = ROOT / "src" / path
    orig = source.read_text()
    assert orig.count(a) == 1, name
    text = orig.replace(a, b)
    if "freed before" in name:
        text = text.replace("    pub certificate: CertificateMap<CertificateTail>,\n    /// Absent for direct",
                            "    pub prefix: ParentPrefix,\n    pub certificate: CertificateMap<CertificateTail>,\n    /// Absent for direct")
    try:
        source.write_text(text)
        run = subprocess.run(
            ["cargo", "test", "-j4", "--offline", "--locked", "--test", "block_header_emulation_115"],
            capture_output=True, text=True, cwd=source.parents[1],
            env={**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": str(ROOT / "work/target")})
    finally:
        source.write_text(orig)
    out = run.stdout + run.stderr
    differ = next((line.split(",")[0] for line in out.splitlines() if "rows differ" in line), None)
    if "could not compile" in out:
        raise SystemExit("mutant does not compile: %s\n%s" % (name, out))
    print("%s: %s -> %s" % (path.split("/")[0], name, differ or "SURVIVED"))
    if differ is None:
        survivors.append(name)
print("killed %d of %d Rust mutants" % (len(MUTANTS) - len(survivors), len(MUTANTS)))
sys.exit(1 if survivors else 0)
