#!/usr/bin/env python3
"""Corruption controls for freeze_block, the drain flag of 0x5486720.

Each mutant changes one decision of freeze_block, the width of its comparison, or its message in
src/bridge/src/finalized_withdrawal.rs. Only the oracle test src/bridge/tests/ledger_drain_freeze_flag_emulated.rs is
run, so every kill comes from the interpreted target rows. The source file is restored afterwards. Run from the
repository root. The three low-dword mutants are killed only by the oracle rows whose heights straddle 2^32.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
MUTANTS = [
    ("equal heights fail the assertion (jb 0x5488e8d)", "Some(freeze) if freeze < height =>",
     "Some(freeze) if freeze <= height =>"),
    ("no assertion (0x5488e8d)", "Some(freeze) if freeze < height => Err(FREEZE_HEIGHT_ASSERTION),",
     "Some(freeze) if freeze < height => Ok(false),"),
    ("flag on any later freeze height (sete 0x5488e93)", "Some(freeze) => Ok(freeze == height),",
     "Some(freeze) => Ok(freeze >= height),"),
    ("flag whenever a freeze height is set (0x5488e79)", "Some(freeze) => Ok(freeze == height),",
     "Some(freeze) => Ok(true),"),
    ("flag without a freeze height (0x5488e80)", "None => Ok(false),", "None => Ok(true),"),
    ("assertion text '>' (0x929b14)", '"assertion failed: freeze_height >= self.locus.context.height()"',
     '"assertion failed: freeze_height > self.locus.context.height()"'),
    ("both arms on the low dwords (64-bit load and cmp 0x5488e82/0x5488e86)",
     "Some(freeze) if freeze < height => Err(FREEZE_HEIGHT_ASSERTION),\n        Some(freeze) => Ok(freeze == height),",
     "Some(freeze) if (freeze as u32) < (height as u32) => Err(FREEZE_HEIGHT_ASSERTION),\n"
     "        Some(freeze) => Ok(freeze as u32 == height as u32),"),
    ("assertion on the low dwords (cmp 0x5488e86, jb 0x5488e8d)", "Some(freeze) if freeze < height =>",
     "Some(freeze) if (freeze as u32) < (height as u32) =>"),
    ("flag on the low dwords (cmp 0x5488e86, sete 0x5488e93)", "Some(freeze) => Ok(freeze == height),",
     "Some(freeze) => Ok(freeze as u32 == height as u32),"),
]


def main():
    original = SRC.read_text(encoding="utf-8")
    survived = 0
    try:
        for name, old, new in MUTANTS:
            if original.count(old) != 1:
                sys.exit(f"mutant site not unique: {name}")
            SRC.write_text(original.replace(old, new), encoding="utf-8")
            run = subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "ledger_drain_freeze_flag_emulated"],
                capture_output=True, text=True)
            failing = [l.split()[1] for l in run.stdout.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
            killed = run.returncode != 0 and bool(failing)
            survived += not killed
            print(f"mutant {name}: {'killed by ' + ', '.join(failing) if killed else 'SURVIVED'}")
    finally:
        SRC.write_text(original, encoding="utf-8")
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} mutants killed")
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
