# RE-010 #3919 exchange leverage replacement before residual settlement

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9dbba0a5bc11a024d729a22237147b4f285b310b. MIT offline extension of
[update-settlement](../update-settlement/README.md).

## Reproduce

From repository root with cached locked dependencies

    p=research/work-items/RE-010-node115-exchange-funding/update-leverage
    bash "$p/check.sh" > work/replacement.log
    cmp "$p/offline.log" work/replacement.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The base map API takes a Position without the native
leverage word. Replacing a key via that API alone leaves the ledger's
zero_leverage set stale. MixedFundingLedger::insert_position now takes
the u32 separately and updates membership for the same address and key.
Absent accounts return the incoming position unchanged as a Rust API
choice. Direct map users still own metadata synchronization.

The static probe reuses the sibling synthetic heap. It inserts key zero
into 63 or 64 entries, replaces it via ELF VA 0x3cd9410 and passes the
same heap through 0x3914040 and 0x44770f0. The second lookup uses either
the tree value at node + index times 64 or the wrapped compact value
at pair +8. The replacement at 0x3cd9517 includes the word at value +4.
At 0x4204004 zero reaches 0x4204018 after the size adjustment. Unchanged
nonzero leverage bypasses the call. With secondary leverage 7, price 1
and side value 1234, zero stores at 0x44832ef before DIV at 0x44833fd.

Inputs give final length, margin tag, old and incoming leverage and native
head. Outputs give tree flag, live zero flag, division fault, secondary
leverage and aggregate, cross and isolated balances, absolute size total,
touched count and three accumulators. Rust compares logical order only.
The four touched sets cycle as in the parent. All users are eligible.

Test results: 32/32 disagreements leaving prior membership intact, including
eight missed and 24 spurious faults. The baseline debug output on the
original source matched the replay's --cfg baseline output. Both updated
profiles agreed on 32/32 cases, 16 promoted, with 13 tests each. Inverting
the guard or changing either debit diverged. The sibling check replayed
with only the funding_settlement.rs hash changed.

Runtime logs: [offline.log](offline.log) includes toolchain, hashes, FDEs,
entry counts, raw branches, rows and negative controls. Only synthetic
Rust runs natively. The call sequence is synthetic, with allocation,
release, copies, scheduling and logs modeled. The division stop projects
to a Rust error. No unwind, caller admission, secondary maintenance on
trades, compiled match, masks, registration or gate claim. Next trace
the clearinghouse's own position installation and leverage initialization
before routing mixed stores through its block hook.
