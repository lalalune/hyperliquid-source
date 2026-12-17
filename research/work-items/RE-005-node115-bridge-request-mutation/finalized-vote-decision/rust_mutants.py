#!/usr/bin/env python3
"""Corruption controls for src/bridge/src/raw_signature_tracker.rs.

Each mutant flips one native decision of 0x368c5b0 in the Rust model; the
raw_signature_tracker integration test must fail for every mutant. The
source file is restored from memory afterwards. Run from the repository root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/raw_signature_tracker.rs")
MUTANTS = [
    ("limit > to >= (0x368cc62 ja)", "if held > OUTSTANDING_VOTE_LIMIT {", "if held >= OUTSTANDING_VOTE_LIMIT {"),
    ("before latch removed (0x368ce32)", "if before {", "if false && before {"),
    ("decided value counted (0x43521f8)",
     "entry.decided.as_ref() != Some(*value) && set.contains(voter)", "set.contains(voter)"),
    ("existing pair charged (0x368cb75)", "if !known {", "if true {"),
    ("decided conflict ignored (0x368ca94)", ".is_some_and(|decided| decided != value)", ".is_some_and(|_| false)"),
    ("late vote decides again (0x368cde5)", "if entry.decided.is_some() {", "if false {"),
    ("membership ignored (0x368c8d1)", "Some(false) => return VoteStep::NotMember,", "Some(false) => {}"),
]


def main():
    original = SRC.read_text()
    survived = 0
    try:
        for name, old, new in MUTANTS:
            if original.count(old) != 1:
                sys.exit(f"mutant site not unique: {name}")
            SRC.write_text(original.replace(old, new))
            run = subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "raw_signature_tracker"],
                capture_output=True, text=True)
            failing = [l.split()[1] for l in run.stdout.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
            killed = run.returncode != 0 and bool(failing)
            survived += not killed
            print(f"mutant {name}: {'killed by ' + ', '.join(failing) if killed else 'SURVIVED'}")
    finally:
        SRC.write_text(original)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} mutants killed")
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
