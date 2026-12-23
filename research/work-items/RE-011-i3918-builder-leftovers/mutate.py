#!/usr/bin/env python3
"""Model mutations for RE-011-i3918-builder-leftovers: each edit to src/evm/src/block_select.rs must make
tests/builder_leftovers_115.rs fail. The file is restored afterwards."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SELECT = ROOT / "src/evm/src/block_select.rs"
MUTATIONS = [
    ("        if out.gas_used.saturating_add(tx.gas_limit()) > block_gas_limit {",
     "        if out.gas_used.saturating_add(tx.gas_limit()) >= block_gas_limit {",
     "an exact fit is deferred"),
    ("            if out.gas_used == 0 {", "            if false {", "an oversized row of an empty block is deferred"),
    ("                rows.push(tx);\n", "", "the deferred row is not put back on its vector"),
    ("        if lowest > current {", "        if lowest > current.saturating_add(1) {", "a gap of one executes"),
    ("        Some(cap) => tip.min(cap),", "        Some(_) => tip,", "the priority cap is ignored"),
    ("        if tip.is_none() {", "        if false {", "a None tip is executed"),
    ("            Executed::Err => out.dropped.push(tx),", "            Executed::Err => {}", "Err rows are not dropped"),
]


def main():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/target"))
    original = SELECT.read_text()
    detected = 0
    for old, new, why in MUTATIONS:
        assert original.count(old) == 1, why
        try:
            SELECT.write_text(original.replace(old, new))
            r = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test",
                                "builder_leftovers_115"], cwd=ROOT / "src/evm", env=env, capture_output=True,
                               text=True)
        finally:
            SELECT.write_text(original)
        hit = r.returncode != 0 and "test result: FAILED" in r.stdout
        detected += hit
        print("mutation %s: %s" % ("detected" if hit else "MISSED", why))
    print("model mutations detected %d/%d" % (detected, len(MUTATIONS)))
    return 0 if detected == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.exit(main())
