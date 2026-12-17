# RE-009 #3923 ABCI pending insertion clocks through replay

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working base e12e45b4bd301f70291996a2177d6f545ad46ef6.

## Evidence

Change types: non-ui
Proof of change: before.log shows the missing caller API on base using
`cargo test --offline --locked --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test scan`
with tests/scan.rs added. Previously the pending map required precomputed
threshold pairs. replay_pending_tree in timer.rs takes insertion clocks,
one delay and the current context. Kept clocks survive a second call.
Primary hits remap membership before filtering. The full sink precedes
the first-mismatch comparison prefix, including any prequeued rows.
Runtime logs: offline.log contains FDE checks, selected ELF VA bytes,
replay hashes, controls, compiler versions and tests. Checkout prefix
redacted and trailing spaces removed. No captured execution.
Test results: from repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/clock-replay/check.sh`.
60 scans with 48036 pending keys matched, 23 tests per Cargo profile
and Clippy passed. Replayed parent facts and all four timer checks.
initial-oracle.log retains the first failed comparison. The initial
oracle always prequeued height 3 even with zero inputs, while the harness
extracts it through the actual lookup. Conditioning the oracle on that
height existing fixed the discrepancy without changing Rust.

## Static basis and limits

The parent and packed-timer packets bind selection, budget, removal,
filtering and the second finalization vector. This check follows the
delay pointer through the tree branch. Finalization at 0x548bf2d passes
state +0x3e50 as tracker. 0x5afa06a and 0x5afa07f save tracker +0x88
in capture word 3 beside the time, tracker, queue and registry pointers.
0x4de057b and 0x4de058b copy words 2 and 3 to stack +0x80, making
the delay pointer word 3 relative to +0x70. 0x4de0755..0x4de0792
pass that capture via the iterator and repeat on a nonzero result.
0x5152101 saves the capture, 0x5152189 dereferences word 3 and
0x515218d loads the binary64 before the duration call. Registry context
comes from owner +0x58. The sink advances 0x68 per row at 0x5a05c63.

21 instruction mutations distinguish the selected operand checks.
Synthetic reverse-inserted keys span empty and 999 through 1003 boundary
cases (999, 1000, 1001, 1003), year rollover and maximum date. The oracle
uses the prior target calendar and rational deadline checks, independently
enumerates removals and compares every retained key, sink order, digest
and comparison outcome. Reversing traversal, charging primary removals,
including empty rows, exclusive maturity and truncating the sink are
distinguished. The delay and registry are assumed stable during each pass.
Malformed-clock rejection before mutation is an API safeguard. Only the
ordered tree and normal returns are covered. No byte registration or
full gate claimed. Next check the other dispatch arm at 0x4de05f7
through 0x57f1690 for pending storage outside the tree representation.
