# RE-010 #3919 exchange payment writes and sample reset

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 63c78fc79f6ab66e812632621453d212f7eb66c8. Replayed at
2c065645c7c5b7ed0c707de42a5e62deae1f047c with vendored dependencies.
Only the exchange Cargo manifest and lock hashes changed. MIT. From the repository root

    d=research/work-items/RE-010-node115-exchange-funding/payment-reset
    bash "$d/run.sh" >work/payments.log
    diff -u "$d/offline.log" work/payments.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: tree-distribution contracted insert and settlement.
serial-collection started from an existing tree, ending before release.
Here distribute_to drives CompactFundingLedger::distribute. The independent
static comparison joins the two-row read loop to the compact insert,
serial collect, residual, record release and reset. The first row reads
seven keys. The second overwrites keys 0 to 2 with negative rates and
3 with zero. Both use the finished map. Inputs retain the prior sample
fixture with the first tree at height zero.

At ELF VA 0x2bdfcb1 pass RSI and low XMM0 to 0x2dc13a0 with a reserved
64-slot deque. On the first insertion equal distances select 0x24bb8c6
via jae, decreasing the head from zero to 63. The old linear fixture
would give the wrong physical header. Check every tag and logical entry
and copy the actual 32-byte header and 1024-byte storage. After 0x2bdfda9
pass that moved map to serial-transfer in a separate image. It repeats
the move with one isolated clearinghouse and checks the pointer through
0x391419a. User lookup calls 0x4551d60. The outer evaluator receives
the 24-byte result header on return. At 0x2bdfec3 a nonempty vector
releases 288 bytes for four slots before 0x2bdffa4 clears lengths.
No payload dereference occurs at release.

A synthetic account holds key 0 through 5, size +3 cross or -3 isolated,
with opposite mode in row two. Both balances start at 100. The three
accumulators start at 5, MAX-1 and MIN+1. A failing row adds key 6
with size two and either six prices or a seventh price of signed MAX.
Stop before the handlers at 0x4205d91 or 0x4205d82. For key zero cross,
the first payment is 375. On fault the cross word stays 475 and the
low accumulator saturates at MIN. On success the residual restores
100 and the size total moves from MIN to MIN+3. Zero override skips
payment. Earlier rows remain cleared on a second-row fault.

Test results: 60/60 streams match both profiles, including 48 faults.
All 12 exchange funding tests pass. Changing the insertion tie branch,
first accumulator destination, residual gate or cleanup scale breaks
the corresponding check. Runtime logs: offline.log records versions,
hashes, ELF FDEs, bytes and raw unsigned outputs. Columns are key, mode,
stop row (2 for success), fault kind (0 normal, 1 index, 2 range), then
per visited row its index, actual fault, returned count, five record
words (asset, payment, size, rate bits, notional, zero-filled if absent),
cross, isolated, three accumulators, absolute size total and touched count.
Free marks a populated return dropped by Rust and a checked release on
target. Ten sample lengths follow. Pending lines are target-only
pre-unwind records, excluded from comparison. Insert lines give key,
bits, tag, head and length.

Static interpretation with separate memories, synthetic TLS and parent
allocator, logging and copy contracts. No captured execution, concurrent
scheduling, allocator identity, unwind behavior, byte masks or gate claim.
Existing foundation and alloc windows cover the insertion helpers. No
new registration. Next check two nonzero payments competing for residual
selection across a wrapped position deque in this joined path.
