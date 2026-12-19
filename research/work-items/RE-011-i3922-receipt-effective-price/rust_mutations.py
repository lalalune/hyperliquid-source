#!/usr/bin/env python3
"""Rust-side mutation controls for receipt_effective_price_115: each edit must fail the replay.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    # `jae` -> `ja` in u128 terms
    ("tip-strictly-above-headroom", "if priority_fee >= max_fee.saturating_sub(base_fee) {",
     "if priority_fee > max_fee.saturating_sub(base_fee) {"),
    # the headroom wraps instead of clamping at 0 (the two cmovb removed)
    ("headroom-wraps", "max_fee.saturating_sub(base_fee)", "max_fee.wrapping_sub(base_fee)"),
    # no base fee taken as base fee 0 (the tag test ignored)
    ("none-base-fee-as-zero", "let Some(base_fee) = base_fee.map(u128::from) else {\n        return max_fee;\n    };",
     "let base_fee = u128::from(base_fee.unwrap_or(0));"),
    # the old store rule: min(max fee, base + tip) truncated to 64 bits
    ("price-truncated-to-u64", "        None => tx.gas_price,", "        None => tx.gas_price as u64 as u128,"),
    # the block's base fee not passed to the price
    ("reply-without-base-fee", "let price = receipt_price(tx, Some(block.base_fee_per_gas));",
     "let price = receipt_price(tx, None);"),
    # the legacy gas price written for every type
    ("dynamic-fee-ignored", "    match tx.dynamic_fee {\n        None => tx.gas_price,",
     "    match None::<DynamicFee> {\n        None => tx.gas_price,"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_effective_price_115",
           "--test", "receipt_logs_115"]
    return subprocess.run(cmd, cwd=CRATE, env=env, capture_output=True, text=True)


def main():
    path = CRATE / "src" / "handlers.rs"
    undetected = 0
    for name, old, new in MUTATIONS:
        original = path.read_text()
        assert original.count(old) == 1, name
        path.write_text(original.replace(old, new))
        try:
            run = test()
        finally:
            path.write_text(original)
        failed = [line.strip() for line in run.stdout.splitlines() if line.strip().startswith("test ") and "FAILED" in line]
        if run.returncode == 0:
            undetected += 1
            print("mutation %-28s NOT DETECTED" % name)
        else:
            print("mutation %-28s replay fails: %s" % (name, ", ".join(failed) or "build"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
