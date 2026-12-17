#!/usr/bin/env python3
"""Break the Rust withdrawal one rule at a time; tests/withdraw_emulated.rs must fail each time.

Run from the repository root. The source is restored afterwards.
"""
from pathlib import Path
import subprocess
import sys

SOURCE = Path("src/action-dispatch/src/withdraw.rs")
MUTANTS = [
    ("request.destination.len() > MAX_TEXT", "request.destination.len() >= MAX_TEXT"),
    ("request.amount.len() > MAX_TEXT", "request.amount.len() >= MAX_TEXT"),
    ("gate.now < gate.open_time", "gate.now <= gate.open_time"),
    ("gate.height < gate.open_height", "gate.height <= gate.open_height"),
    ("gate.height >= gate.base_height", "gate.height > gate.base_height"),
    ("base_height.saturating_add(5_000)", "base_height.wrapping_add(5_000)"),
    ("gate.latched && !gate.latch_ignored", "gate.latched"),
    ("checked_mul(1_000)", "checked_mul(1_001)"),
    ("nonce <= account.last_nonce", "nonce < account.last_nonce"),
    ("unwrap_or(0).saturating_add(amount)", "unwrap_or(0).wrapping_add(amount)"),
    ("needed > gate.bridge_balance", "needed >= gate.bridge_balance"),
    ("amount > MAX_UNITS", "amount >= MAX_UNITS"),
    ("destination == [0; 20] || destination == USDC", "destination == [0; 20]"),
    ("destination == [0; 20] || destination == USDC", "destination == USDC"),
    ("amount <= gate.fee", "amount < gate.fee"),
    ("account.withdrawable < amount", "account.withdrawable <= amount"),
    ("account.withdrawable < amount", "account.withdrawable < amount - gate.fee"),
    ("net: amount - gate.fee", "net: amount"),
    ("        rows.sort_by_key(|row| row.key);\n", ""),
    ("sum.saturating_add(row.stake)", "sum.wrapping_add(row.stake)"),
    (".filter(|row| row.stake != 0)", ""),
    ("row.stake as f64 / total as f64 * fee as f64", "row.stake as f64 * fee as f64 / total as f64"),
    ("* fee as f64) as i64", "* fee as f64).round() as i64"),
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
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
                 "src/action-dispatch/Cargo.toml", "--test", "withdraw_emulated"], capture_output=True, text=True)
        finally:
            SOURCE.write_text(source)
        # An overflow or a failed `expect` also counts: the test fails.
        failed = "test result: FAILED" in run.stdout
        survived += not failed
        print(("killed   " if failed else "SURVIVED ") + " ".join(f"{old} -> {new}".split()))
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    sys.exit(bool(survived))


if __name__ == "__main__":
    main()
