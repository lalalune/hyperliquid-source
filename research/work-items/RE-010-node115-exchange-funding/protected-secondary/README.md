# RE-010 #3919 exchange protected leverage and the funding user

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 1ede0d797892bfea3673ead3a13c85277f72e9c3.

## Reproduce

From the repository root with cached dependencies

    q=research/work-items/RE-010-node115-exchange-funding/protected-secondary
    bash "$q/check.sh" > work/secondary.log
    cmp work/secondary.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use the same packet with argument before on the base to reproduce before.log.
The script specializes the protected-size and protected-block Rust harnesses
for a funding-only secondary user. It records hashes of both generated harnesses.
Only offline Rust and static Python interpretation run.

## Evidence

Change types: non-ui

Proof of change: Both protected update and residual funding use the DEX
secondary store at +0xa8. See protected-block and margin-residual for
the heap setup. At ELF VA 0x4201cc2 equal nonzero position leverage
bypasses notification. On change the call at 0x4201cd1 reaches 0x44831a0
with the user, asset and new leverage 20. For the selected side value
1234, zero old secondary leverage faults at 0x44832ea before replacement
at 0x44832ef. The Rust diagnostic is InvalidState. With prior leverage 7
and aggregate 10 the two saturating steps produce 61. With aggregate 1000
they produce 885. Previously both aggregates stayed untouched when the
funding projection alone supplied the secondary user.

Test results: before.log has 12/32 protected discrepancies including four
missed stops and 10/16 block discrepancies per profile. offline.log has
32/32 and 16/16 equal in debug and release, plus 18 tests per build.
Six mutations changed the reference outputs. The first input extends
protected-size with initial secondary leverage and aggregate. Its output
columns are unchanged. The second trace uses protected-block columns,
including post-settlement balances, accumulators and batch total.

Runtime logs: offline.log records input and output hashes, tool versions,
FDEs and focused instruction bytes. The previous protected-size replay
also agreed apart from source or lock hashes. Baseline make doctor and
make verify passed. catalogue-check flagged stale README.md.
The synthetic user and helper assumptions of the two parent packets apply.
A complete margin user takes precedence as in residual funding. Conflicting
duplicate snapshots, unwind, code identity, masks and full exchange gates
remain outside the claim. No registration requested. Next trace the
resting-order aggregate debit against this same funding-only user.
