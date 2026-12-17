# RE-010 #3919 exchange protected position into block funding

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 0964f035c71aa5f3a5d4cebac26a909c162c5aa5. MIT.

## Reproduce

From the repository root with cached Cargo.lock dependencies

    d=research/work-items/RE-010-node115-exchange-funding/protected-block
    bash "$d/check.sh" > work/protected.log
    cmp work/protected.log "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

For the base use the same packet and command with argument before.
The historical log ends after the output hashes. The harness borrows the
existing margin test constructors. Only offline Rust and Python run.

## Evidence

Change types: non-ui

Proof of change: At ELF VA 0x447e41a the protected caller supplies a pointer
to the leverage argument on the stack. The evaluator uses 20 as established
in RE-010-node115-exchange-order-consumption. The occupied path loads +4
at 0x4201b3c. Isolated above 20 skips conversion at 0x4201c36. Otherwise
the changed terms store at 0x4201c73 precedes size and aggregate updates.
The same heap passes through 0x3914040 and 0x44770f0. Residual settlement
now sees the nonzero word at 0x4204004 through the updated Rust zero set.
The second user's membership survives. The former stale marker led to
NewLeverageZero and interrupted the block before sample reset.

Test results: [before.log](before.log) has 4/16 failures per profile.
[offline.log](offline.log) has 16/16 equal rows and 18 passing focused
tests each for debug and release. Inputs cycle mode and prior leverage
twice across different compact heads. Outputs are mode, leverage, table,
margin secondary leverage and aggregate, first cross and isolated balances,
second isolated, three accumulators and signed batch total. Three branch,
arithmetic and table mutations diverged.

Runtime logs: offline.log records FDEs, tool versions, hashes, raw instructions
and comparisons. Baseline make doctor and make verify passed. catalogue-check
reported stale README.md on the unedited base. Shared files left unchanged.
The parent evaluator models memory helpers, scheduling and logging. Synthetic
addresses preserve order, with the protected predicate supplied on the static
side. Rust runs the guard, sample rate and reset. Static inputs supply the
rate and start at the protected callee, with no intervening trades. The two
Rust secondary projections start equal. Only the margin one is compared.
No byte matching, masks, gate change or registration. Next check funding
with a margin-only secondary row.
