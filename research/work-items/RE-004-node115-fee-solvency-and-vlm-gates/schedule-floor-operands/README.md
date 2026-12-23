# RE-004 #3913 — bind the two fee schedule floor records

Fees, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
This corrects the integrated first pass in `src/node115-fees/src/{tiers,solvency}.rs`.
The independent regression cases live in `src/node115-fees/tests/solvency_binding.rs`.

## Evidence

Change types: non-ui

Proof of change: [target.txt](target.txt) records ELF VAs, indexed FDEs and
selected raw instructions. In 0x36a1c20..0x36a31ff the load at 0x36a1c6c
copies +0x88 and +0x90 together. UNPCKHPD at 0x36a2667 duplicates the
high lane into the saved pair. Both records at rsp+0x140 use the low
original lane at +0x28, the saved last stake discount at +0x30 and
the duplicated high lane at +0x38 **and** +0x40. Both direct calls
(0x36a2e1c and 0x36a2eba) branch to failure on a zero AL.
See also [the caller analysis](../../RE-001-node115-fee-schedule-post/README.md).
Field names follow the existing schedule interpretation. The legacy
argument remains for the engine caller but has no independent native slot.

In 0x36a58d0..0x36a5d40, 0x36a59aa multiplies the last cross by
one minus +0x28. The rounded product is saved at rsp+0x28. The first
branch multiplies by complements of +0x30 and +0x40 in order. The
other rereads the saved product at 0x36a5afb and uses the complement
of +0x38. This corrects the earlier stake-first interpretation. The
[existing byte comparison](../../RE-004-node115-solvency-byte-match/README.md)
binds the FMA calls. At 0x36a5a78 the 0.1 scale uses a separately
rounded maker product as addend. UCOMISD and JA at 0x36a5a92/96 reject
a result below the value at 0x459388.

With cross 0.000101, referral 0.04, stake 0.2, keep 0.1 and maker
−1.981120000000001e-05, swapping the first two factors raises the
net by one binary64 step. At scale 0.1 the swapped value reaches the
floor exactly and the target order fails. A smaller rebate passes.
The replay computes the fused step with exact rational arithmetic.
A separate control substitutes 1.0 for the duplicated 0.1 in the
second product, forcing failure at all six scales with zero maker.

Test results: [before.txt](before.txt) shows all three new tests failing
on the base with only the test added. [after.txt](after.txt) shows 3/3
passing. [suite.txt](suite.txt) records all 172 passing crate tests.

Runtime logs: All results above are offline. Only reconstructed Rust runs.
The target is read as data. The replay lists tool versions and both
FDE rows. Use the checked-in Cargo.lock and default debug profile.

## Reproduce

From repository root with the authenticated FDE index (`make fde-index`):

```sh
P=research/work-items/RE-004-node115-fee-solvency-and-vlm-gates/schedule-floor-operands
python3 "$P/replay.py" >work/fee-replay.txt
diff -u "$P/target.txt" work/fee-replay.txt
cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml --target-dir work/fee/build --test solvency_binding -- --test-threads=1
cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml --target-dir work/fee/build
```

## Limits

Finite schedule inputs, ordinary round-to-nearest ties-to-even, gradual
underflow and masked exceptions are assumed. The result covers the
numerical predicate, excluding FP exception timing, native diagnostics,
allocation and the second traversal. No compiled identity, new window,
normalization, full validation or gate claim. Next trace the result tag
of 0x457cbf0 into the helper's final AL before composing its traversal.
