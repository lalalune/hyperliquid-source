# RE-006 #3915 · Resolve the spot market flag during size admission

Orderbook on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4e1439d53dbf8682ad7c3b697f5f98f8b92f3a03.

## Evidence

Change types: non-ui

Proof of change: Previously spot-trigger supplied a Boolean at 0x5af1bcd.
Scaled::check_indexed in src/node115-order-group-admission/src/conversion/consumer.rs
now uses consumer/market_flags.rs with the original frozen market snapshot.
The supplied blocked_market method panics in the new driver. The static
instruction evaluator enters the actual slot 0x64e4ec0 target 0x3c11a70 and
its direct callee 0x4556d70. See offline.log for FDEs, relocation, bytes and
visited branches. Text file offsets are VA minus 0x1000.

The indexed stride-32 row's second word selects the key. At +0x2f8 the
negation overflow selects the tree. Node length is at +98 decimal, flags at
+100, children at +112. Otherwise the deque search returns a logical index,
checked against length before wrapping and reading +8 in a 16-byte pair.
A miss produces one. The caller tests the full low byte before checking
side. These map types are inferred, consistent with RE-004-order-host-checks-115.
The bounds edge remains a panic as in RE-001-node115-loc-edge-3c11b73.

Test results: Run from repository root with Python 3, Capstone and GNU binutils

    bash research/work-items/RE-010-node115-order-group-admission/spot-flags/check.sh

Runtime logs: offline.log records rustc 1.95.0, inputs, 23 tests and 1080
static comparisons per profile from 0x55650b0. Formatting and Clippy passed.
The prior spot-trigger fixture supplies the remaining five query results,
allocation hooks and initial scratch. Compare the same 345 bytes including
ownership, scratch, events and queries, with tag zero throughout. Five deque
heads, empty maps, leaf and synthetic short internal nodes test lookup only.
Both market indices, two sides and lots 0/1/6 yield 608 market rejections
and 360 zero-lot rejections. Replacing zero with one, two or absence (fixture
code 254) changes all 16 nonzero-lot outputs per control. An exploratory
layout comparison gave zero changes for equivalent maps as expected.

Two isolated -O builds agree. comparison.json and plain compiler hex
record raw failures without masks. Register allocation changes the load
and shifts the cold block by one byte (279 vs 278). The local search is
291 vs 289, distinct from the existing foundation registration at 0x4556d70.
No registration or gate requested. No node execution, panic replay, updates,
tree balancing, or claim of nominal layout identity. Next resolve the
amount slot 0x64e4ed8 and preserve overflow versus cold failures.
