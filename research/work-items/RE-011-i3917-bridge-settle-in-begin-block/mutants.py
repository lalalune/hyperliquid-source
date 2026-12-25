#!/usr/bin/env python3
"""Break the settlement in hl-node's begin block one rule at a time; a test below must fail each time.

Run from the repository root. The source is restored afterwards. CARGO_TARGET_DIR is respected.
"""
from pathlib import Path
import subprocess
import sys

SOURCE = Path("src/hl-node/src/block_actions.rs")
MUTANTS = [
    ("    bridge.settle_deposits(&l1_validators.members, replay, at);\n", ""),
    ("bridge.settle_deposits(&l1_validators.members,", "bridge.settle_deposits(&l1_validators.unpaid,"),
    ("BridgeTime::new(clock.date, clock.seconds, clock.nanos);\n    bridge", "BridgeTime::new(clock.date, clock.seconds, 0);\n    bridge"),
    ("|usage| &mut usage.weight)", "|usage| &mut usage.weight).filter(|weight| **weight < 300)"),
    ("self.usage.get_mut(signer).map(", "self.usage.get_mut(&[0; 20]).or(None).map("),
]


def main():
    source = SOURCE.read_text()
    survived = 0
    for old, new in MUTANTS:
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            SOURCE.write_text(source.replace(old, new))
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "-j", "4", "--manifest-path", "src/hl-node/Cargo.toml",
                 "--lib", "settles_deposits_as_115"], capture_output=True, text=True)
        finally:
            SOURCE.write_text(source)
        failed = "test result: FAILED" in run.stdout
        if not failed and "test result: ok" not in run.stdout:
            sys.exit(f"does not compile: {new!r}\n{run.stderr[-2000:]}")
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
