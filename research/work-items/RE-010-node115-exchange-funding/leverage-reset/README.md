# RE-010 #3919 exchange leverage fault before sample reset

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c0648cf6fbbc2e3db08681b3d418e6c5209cd57. MIT. From repository root

    p=research/work-items/RE-010-node115-exchange-funding/leverage-reset
    bash "$p/run.sh" >work/stale.log
    diff -u "$p/offline.log" work/stale.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: residual-leverage tested a stale entry in isolation.
payment-reset covered earlier oracle and notional exits. This joins the
overwritten rate map to the later leverage failure and observes which
ledger writes and sample resets have already occurred. Rust calls
distribute_to with CompactFundingLedger::distribute and checks the exact
DistributionStop row, user, asset and NewLeverageZero cause.

Static ELF VAs and calls appear in offline.log. The single payment
for asset zero is +375 cross or -375 isolated. After correction the
balance returns to 100. The call at 0x4203fdc leaves the absolute size
total at MIN+3. A position leverage of one bypasses 0x4204018 and leaves
the stale secondary word at seven. Zero takes the call. With positive
side values 1234 and UINT32_MAX the store at 0x44832ef precedes DIV ECX
at 0x44833fd. With 2^32 and 2^63 the store at 0x44832dc precedes DIV RCX
at 0x44833d6. Both stop with zero divisor, secondary leverage zero,
aggregate 1000 and a touched user. No failed row returns a vector or
resets samples. A previously completed row stays cleared.

Runtime logs: offline.log includes tool versions, hashes, FDEs, raw
instructions and unsigned output. Numeric lines encode side value,
first mode, stop index (2 for normal), then per visited row the index,
fault bit, cross, isolated, three accumulators, size total, touched count,
secondary leverage and aggregate. Free marks a completed vector release.
Ten sample lengths follow. Stop lines give the pre-DIV snapshot including
control runs. Insert lines are inherited rate observations.

Test results: compare 24 streams in both profiles, including 16 faults
and eight nonzero-leverage controls. Redirecting either store from +48
to +52 leaves seven visible and breaks the comparison. Static only.
Synthetic stale projections test ordering without asserting production
reachability. The inherited payment-reset allocator, TLS, separate images,
copy and diagnostic contracts remain. Stopping before DIV models no
later effects, signal handling or unwinding. No masks, compiled identity,
registration or gate change. Next test the error boundary when several
payments have already populated the pending record vector.
