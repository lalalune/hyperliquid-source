# RE-010 #3914 — Tracker mismatch through the last tag 95 release

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 11e7ff41c791a5c8355035f4ed077bf09a2c250d exposed separate
handoff and step APIs. Independent Rust compare_and_cleanup in
src/node115-slice20-equal/tag95_tracker.rs now connects them.

## Evidence

Change types: non-ui

Proof of change: Run from repo root
`bash research/work-items/RE-001-node115-slice20-equal/tag95-cleanup/check.sh`.
Runtime logs: [offline.log](offline.log) contains toolchain, hashes,
FDEs, disassembly and static call/data evidence (text VA minus
4096). See ../tag95-drain for the full callee. No captured execution.

The right payload selected by 0x53dbf19 reaches 0x53dc0b0.
The 0x53dc150 loop passes output at RSP+80 and state at RSP+8.
At 0x53dc15b only the first output word gates repetition. Reuse
the tracker projection through the first call, check the loop
operands and back edge, then feed every projected write to the
next iteration. Error edges stop before the next test. For the
null root, unwritten words are inert because kind and count are
zero. Synthetic images use strides of 512 and up to 43 nodes per
tree. The first replay exceeded the step fixture stack offset.
This replay reserves stack space above both trees.

## Implementation and comparison

Test results: 206/206 final decisions and 968 ordered release
triples agreed. 51 continuations, 122 mismatches, 22 short drains
at 0x51dcf63 and 11 comparator faults at 0x4e5665a. Includes
underfilled synthetic trees, equal headers, separate first-record
differences, counts through total+1, widths to 11, heights to 3
and 4 detected release-size mutations. Prior 6528 tracker cases
replayed. Two optimized Rust archives identical. Debug and release
27 tests each, Clippy and fmt pass. The executable observes release
arguments only. A per-image step limit protects against malformed
cycles. No live allocator effects or inference of valid tree shape.
No single-body comparison, masks, registry candidate or gate.
Next compare compiled enum destruction against the 187-byte caller.
