# RE-006 #3915 · Spot triggers, size admission and client IDs

Orderbook, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 0d3a1386b22e3ec78addb662bde22a9feed136b1.

## Evidence

Change types: non-ui

Proof of change: The prior projection stopped after quantity at
0x517c154. Scaled::check_spot in
src/node115-order-group-admission/src/conversion/consumer.rs
continues to 0x517c25e or returns the outer rejection vector. Text
VAs minus 4096 give file offsets. FDEs, relocation targets, visited
instruction bytes and branches are in offline.log.

At 0x517c19e non-2 tags use the same exact price helper for row +0.
On error the copy at 0x517c38f retains lots. On success the two
quotient stores overlap the byte from row +8. At 0x517c21a lots,
side, identity and market enter 0x5af1ba0. Zero lots precede the
market predicate and the nonzero side check. The ordinary user
lookup rejects a null first return register. The class branch gives
0x195 for one or 0x193 with byte two set to seven when the other
nonzero class meets flag one. A token check, missing entry or failed
conversion gives 0x192, 0x6a or 0x6b respectively. At 0x5af1d99
the unsigned comparison permits equality with the halved qword.
Table names and capacity interpretation are inferred.

Failures copy the slot at 0x517c7ca. Success reuses after_lookup
for row +36 and the following 16 bytes. A present all-zero ID
writes only 0x84 to the separate destination at 0x517c453.

Test results: From repository root run

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-trigger/check.sh"
    bash "$p/spot-scale/check.sh"

Runtime logs: offline.log includes input and output hashes and the
prior suite summary. Rust 1.95.0 debug and release each passed 23
tests, 2544 scale replays and 5544 new comparisons. There were 160
continuations and 5384 owned rejections. All 80 client errors detect
a zeroed scratch tail. Cases include one-bit side changes, invalid
triggers, odd capacity 11 and u64 maximum with adjacent amounts.
Clippy initially flagged enum size. The continuation now drops
consumed metadata. Final Clippy and formatting passed.

The static model starts at 0x55650b0. It supplies synthetic memory,
allocator hooks and call returns at 0x5af1bcd, ce4, d16, d54, d71
and d8d (same prefix). It compares ordered queries, both scratch
images on continuation, active variant, numeric values or the full
owned error, descriptor and heap events. For tag two only byte zero
of the variant is active, so bytes 1..9 are zeroed on both sides.
No captured execution. Alternate user tree, query implementations,
other rows and downstream updates remain open. No compiled placement
or gate requested. Next resolve slot 0x64e4ec0 to replace the market
predicate with actual state reads.
