# RE-010 #3924 — ordered scheduled cancellation calls

Action-dispatch on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b618d3fd187cedd6f599071d575757c99994a223. MIT. Static offline
analysis and tests of independent Rust only.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 and the checked-in Cargo.lock, default test profile.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/cancellation-calls
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence

Before this change cancellation-inputs ended at a stream of potentially
duplicate IDs. accounts/cancellation_calls.rs joins Visit::market_user
with that stream and snapshots the IDs before the first per-order call.
Supply decoded collections and slot storage for the resolved user and
market. The scheduled visitor sets mode 1 independently of reason. See
the sibling market-visitors, market-user-lookup and cancellation-inputs
packets for both caller prefixes and mode selection.

trace.txt compares two complete target FDEs by ELF VA. 0x23f665e calls
0x22ba390 and spot inlines construction then calls 0x22bf3b0 at
0x23e39b8. In each instruction pair the left listing includes operands
and the right retains VA and raw bytes. All 2491/2549 equal bytes and
58 differences are accounted for. Outside 21 four-byte relative fields
2465/2465 bytes agree. Each field must resolve identically, including
five E8 calls, twelve RIP-relative calls through six slots and four
LEAs into two shared location records. The slots resolve via five
RELATIVE addends and one memcpy GLOB_DAT. Both data records relocate to
0x43a956, alloc B-tree navigate.rs at lines 161 and 534. No operand
is ignored. Flipping one byte per field and the first opcode failed
comparison in all 22 cases. Ten decision operand mutations also failed.

0x22bac28 selects the external path at 21 entries. Short runs use
unsigned insertion comparisons at 0x22bac59, 0x22bace5 and 0x22bad14.
The long path uses slot 0x64e4df0 to 0x4f3b740. Both rejoin 0x22babc8.
0x243c310 calls 0x1d324d0, whose 0x1d32601 and 0x1d32616 equality
tests consume repeats before a single append and count increment at
0x1d325b0. Ordered set semantics are inferred from this path and the
existing RE-010-node115-exchange-spot-preprocess analysis. Full nested
sort behavior beyond 0x4f3b7e8 remains unverified.

Both loops use 0x2444c50 and fetch an eight-byte key at node+8+8*index.
Perpetual calls 0x23ce3e0 with the original address. Spot copies the
20-byte address before 0x23d0600. Both pass the low reason byte in R9D.
After exhausting a hit, even with zero IDs, mode 1 reaches 0x2dcb040 or
0x2dcc500 respectively. A lookup miss jumps past this stage. Rust emits
these boundaries by value. Callee effects, return handling, allocation
and cleanup, physical pointer identity and full ELF equivalence remain
open. Next check how the trailing calls modify the market user index.

## Results and limitations

No Rust object comparison, registration or gate requested. Two target
copies with matching referents do not establish a Rust byte match.
The tests cover both book routes, repeated IDs across sources, stale
indices, unsigned high keys, misses, empty hits and 20/21/65 entries.

On this base make verify passed imports but failed on a packet digest
for ../../../src/exchange/src/perp_trade_limits.rs. Its working and
HEAD SHA-256 were both
be244ebe4c1052a057481dbea45f6ca9bc51510e9ce848aeb26df9609d1d5b14.
make catalogue-check reported stale research/catalogue/components.json.
No changes made to either shared path.

tests.log records 370 passed, zero failed and zero ignored across the crate.
