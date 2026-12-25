#!/usr/bin/env python3
"""Break the start value of dvpd and its stored form one rule at a time; a test must fail each time.

Run from the repository root. The sources are restored afterwards. CARGO_TARGET_DIR is respected.
"""
from pathlib import Path
import subprocess
import sys

BRIDGE = ("bridge", ["--test", "absent_members_emulated"])
LEDGER = ("hl-node", ["--lib", "ledger"])
MUTANTS = [
    (BRIDGE, "machine.rs", "DEFAULT_DVPD: f64 = 10.0", "DEFAULT_DVPD: f64 = 0.0"),
    (BRIDGE, "machine.rs", "            lfd: None,", "            lfd: Some(BridgeTime::new(0, 0, 0)),"),
    (BRIDGE, "machine.rs", "            oaw: false,", "            oaw: true,"),
    (LEDGER, "bridge_ledger.rs", "        DEFAULT => 0,\n", ""),
    (LEDGER, "bridge_ledger.rs", "        0 => VOTED_ZERO,\n", ""),
    (LEDGER, "bridge_ledger.rs", "        0 => Ok(DEFAULT_DVPD),\n", ""),
    (LEDGER, "bridge_ledger.rs", "        VOTED_ZERO => Ok(0.0),\n", ""),
    (LEDGER, "bridge_ledger.rs", "if other == DEFAULT_DVPD.to_bits()", "if other == 1"),
]


def main():
    survived = 0
    for (crate, tests), name, old, new in MUTANTS:
        path = Path("src") / crate / "src" / name
        source = path.read_text()
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            path.write_text(source.replace(old, new))
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j", "4",
                 "--manifest-path", f"src/{crate}/Cargo.toml", *tests], capture_output=True, text=True)
        finally:
            path.write_text(source)
        failed = "test result: FAILED" in run.stdout
        if not failed and "test result: ok" not in run.stdout:
            sys.exit(f"does not compile: {new!r}\n{run.stderr[-2000:]}")
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()), flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
