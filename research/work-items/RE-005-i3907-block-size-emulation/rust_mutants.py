#!/usr/bin/env python3
"""Rust-side mutation controls. Each edit of src/bincode-fork must fail the named test; the source file is restored
afterwards."""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/bincode-fork"
MUTANTS = (
    ('de.rs', 'payload vector claims 40 bytes per element',
     'decode_elements_with(d, 8, ', 'decode_elements_with(d, 40, '),
    ('de.rs', 'header read before the signature',
     '            signature: BlockSignature::decode(d)?,\n            header: BlockHeaderWire::decode(d)?,\n            blobs: decode', '            header: BlockHeaderWire::decode(d)?,\n            signature: BlockSignature::decode(d)?,\n            blobs: decode'),
    ('block_rows.rs', 'payloads counted before the header',
     '        self.signature.encode(e)?;\n        self.header.encode(e)?;\n        self.blobs.encode(e)', '        self.signature.encode(e)?;\n        self.blobs.encode(e)?;\n        self.header.encode(e)'),
    ('enc.rs', 'year 1 to 1970 is one day longer',
     'days - 719_163', 'days - 719_164'),
)
survivors = []
for path, name, a, b in MUTANTS:
    source = CRATE / "src" / path
    orig = source.read_text()
    assert orig.count(a) == 1, (name, orig.count(a))
    try:
        source.write_text(orig.replace(a, b))
        run = subprocess.run(["cargo", "test", "-j4", "--offline", "--locked", "--no-fail-fast", "--test", "block_size_emulation_115"],
                             capture_output=True, text=True, cwd=CRATE,
                             env={**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR", str(ROOT / "work/target"))})
    finally:
        source.write_text(orig)
    out = run.stdout + run.stderr
    if "could not compile" in out:
        raise SystemExit("mutant does not compile: %s\n%s" % (name, out))
    failed = sorted({line.split()[1] for line in out.splitlines() if line.startswith("test ") and "FAILED" in line} - {"result:"})
    print("%s: %s -> %s" % (path, name, "fails " + ", ".join(failed) if failed else "SURVIVED"))
    if not failed:
        survivors.append(name)
print("killed %d of %d Rust mutants" % (len(MUTANTS) - len(survivors), len(MUTANTS)))
sys.exit(1 if survivors else 0)
