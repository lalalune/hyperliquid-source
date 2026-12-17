# RE-008 #3928 staking | ChangeProfile input checks

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c plus the accompanying Rust diff.
Independent semantic reconstruction of the inner change arm with supplied fields.

## Evidence

Change types: non-ui
Proof of change: before.log records the new test on the base implementation returning
304 instead of 340. Nine synthetic cases now check first errors and unchanged
state on failure, including lookup misses, limits and overlapping failures.
Runtime logs: offline.log contains the digest, versions, FDEs, RELATIVE slots,
selected instruction bytes at ELF VAs and focused test. suite.log records suite totals.
Test results: 53 tests passed on Linux x86-64. control.log records a rejected
101-byte-limit mutant in a disposable copy.

The action call at 2c77a3c resolves through 64e7f10 to 3c3d480.
In arm 1 the +8 presence bit gates an unsigned comparison of +10 (hex)
against 0xccccccccccccccb. Above it, 3c3d5ad writes 154 before the
+d0 map lookup (empty tree to 3c3de48, tag 95). At 3c3e7c6 the same
optional value replaces profile +30, tying it to commission via 469b620.
The two supplied string lengths (+28/+40) pass through stack +38/+c0.
At 3c3e161 and 3c3e2fc the strict unsigned cutoffs are 101 and 1001.
Either failure writes 158 and length at result +18. Success leads to
3c3e884 and the 3c3a877 indirect call to 469b540, where even a 51-byte
name fails with 130. All addresses, offsets and tags in this paragraph
are hexadecimal except decimal string lengths.

## Reproduce from repository root

    p=research/work-items/RE-008-node115-staking-crate-map/change-input-bounds
    bash "$p/replay.sh"
    bash "$p/control.sh"
    cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml

To reproduce before.log use the same focused cargo command from replay.sh
with only tests/change_input_bounds.rs added to base. Existing lockfile,
debug defaults. No captured execution, compiled comparison, masks, helper
closure, layout equivalence or gate requested. Model fields are inferred
from data flow. Allocation cleanup and the full error payload remain open.
Next resolve optional inputs and cooldown writes on same-value updates.
