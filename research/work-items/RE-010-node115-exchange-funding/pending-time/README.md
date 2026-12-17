# RE-010 #3919 exchange pending payments at a later position fault

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fae05a390d4dc9fa07096293b97913fbbf3e8f30. MIT. From the repository root

    p=research/work-items/RE-010-node115-exchange-funding/pending-time
    bash "$p/run.sh" >work/pending.log
    cmp "$p/offline.log" work/pending.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: timed-ledgers stopped at RCX and payment-reset excluded
pending records from comparison. Here the guard advances once at period
1000, the owner snapshot replaces a cleared stack slot, and payment-reset
checks all twelve argument bytes before serial-transfer repeats them in
its separate image. The shared overwritten map feeds the actual serial path.
At ELF VA 0x42057ef..0x4205854 each append writes five words, address,
date at +60 and seconds/nanos at +64 before incrementing length. Inspect
rsp+0x40 before 0x4205d91 or 0x4205d82. Neither user nor ledger returns.

The five-slot deque begins at four. Assets 0 and 1 pay 250 and -750.
Asset 2 has size zero, one or minus two. Asset 3 has a zero rate.
Asset 6 fails the price bound or signed product. The two epoch fixtures
share a bucket yet keep distinct flags and submillisecond values.
The final fixture carries more than a billion nanoseconds unchanged.

Runtime logs: offline.log records versions, inputs, FDEs, bytes and raw
unsigned state. Numeric rows give three time words, starting mode, signed
third size, diagnostic (1 index, 2 product), bucket, row, length, cross,
five isolated/three-accumulator groups, then asset, payment, size, rate bits,
notional and three time words per record, followed by ten sample lengths.

Test results: 36/36 streams and 96 pending records agree in both builds.
Rust runs Distribution::run with CompactFundingLedger::distribute on
the full faulting input and checks retained writes against settle_compact
on a separate prefix without the final key. That prefix supplies the
record comparison because Rust discards its local vector on error.
All samples survive. Three operand mutations change the compared state.
Both exchange suites pass (12 tests).

Only offline instruction interpretation and independent Rust execute.
Parent allocator, TLS, logging, timer and copy contracts apply. No unwind,
native recovery, concurrency, masks, code identity, registration or gate
claim. Next test the sampling clock and common auxiliary map across rows.
