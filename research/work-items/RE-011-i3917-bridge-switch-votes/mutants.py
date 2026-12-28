#!/usr/bin/env python3
"""Break the Rust votes one rule at a time; tests/bridge_switch_votes_emulated.rs must fail each time.

Run from the repository root. The source is restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

SOURCE = Path("src/exchange/src/global_actions.rs")
MUTANTS = [
    ("text.len() > crate::hard_policy::MAX_TEXT_LEN", "text.len() >= crate::hard_policy::MAX_TEXT_LEN"),
    ("return Err(reject(0x158));", "return Err(reject(0xb0));"),
    ("Ok(value) if value < 0.0 => Err(reject(0x154)),", "Ok(value) if value < -0.75 => Err(reject(0x154)),"),
    ("Ok(value) if value < 0.0 => Err(reject(0x154)),", "Ok(value) if value < 0.0 => Ok(-value),"),
    ("*self.oaw &= v;", "*self.oaw = v;"),
    ("*self.oaw &= v;", ""),
    ("*self.latched = v;", "*self.latched |= v;"),
    ("GlobalVote::BB(UpperBb::O(v)) => *self.oaw = v,", "GlobalVote::BB(UpperBb::O(v)) => *self.oaw |= v,"),
]


def main():
    source = SOURCE.read_text(encoding="utf-8")
    survived = 0
    for old, new in MUTANTS:
        if source.count(old) != 1:
            sys.exit(f"not unique: {old!r}")
        try:
            SOURCE.write_text(source.replace(old, new), encoding="utf-8")
            run = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/exchange/Cargo.toml",
                 "--test", "bridge_switch_votes_emulated"], capture_output=True, text=True)
        finally:
            SOURCE.write_text(source, encoding="utf-8")
        failed = "test result: FAILED" in run.stdout
        if not failed and "test result: ok" not in run.stdout:
            sys.exit(f"does not compile: {new!r}\n{run.stderr[-2000:]}")
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + f"{old} -> {new}", flush=True)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
