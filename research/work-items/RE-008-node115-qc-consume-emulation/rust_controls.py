#!/usr/bin/env python3
"""Corruption controls for tests/qc_consume_vectors.rs (RE-008-node115-qc-consume-emulation).

Each control rewrites one statement of src/node115-consensus/src/voting.rs, runs the
vector test and requires a failure; the original file content is always restored.
The baseline run must pass. Prints a compact log (rust-controls.log is its retained copy).
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODEL = ROOT / "src/node115-consensus/src/voting.rs"
CMD = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
       str(ROOT / "src/node115-consensus/Cargo.toml"), "--test", "qc_consume_vectors"]
CONTROLS = [
    ("M1 replace the highest QC on an equal round",
     "qc.round > prev.summary().round", "qc.round >= prev.summary().round"),
    ("M2 compare only the first 16 hash bytes",
     "if existing != qc.block_hash {", "if existing[..16] != qc.block_hash[..16] {"),
    ("M3 store the conflicting hash",
     "                return Some(QcEquivocationAlert {",
     "                self.certified_blocks.insert(qc.round, qc.block_hash);\n"
     "                return Some(QcEquivocationAlert {"),
]


def run(label):
    proc = subprocess.run(CMD, cwd=ROOT, capture_output=True, text=True)
    lines = (proc.stdout + proc.stderr).splitlines()
    keep = [f"== {label}: exit {proc.returncode}"]
    for i, line in enumerate(lines):
        if line.startswith("test ") or line.startswith("test result"):
            keep.append(line)
        elif "panicked at" in line and i + 1 < len(lines):
            keep.append(line.split("' (")[0] + "' " + line.split(" panicked at ")[1])
            keep.append("  " + lines[i + 1])
    return proc.returncode, keep


def main():
    original = MODEL.read_text(encoding="utf-8")
    log, status = [], 0
    try:
        code, out = run("baseline")
        log += out
        status |= code != 0
        for label, old, new in CONTROLS:
            if original.count(old) != 1:
                log.append(f"== {label}: statement not found once")
                status = 1
                continue
            MODEL.write_text(original.replace(old, new), encoding="utf-8")
            code, out = run(label)
            log += out
            status |= code == 0
    finally:
        MODEL.write_text(original, encoding="utf-8")
    print("\n".join(log))
    print("OK" if not status else "FAILED")
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
