# RE-006 #3915 — which payload reaches kind-one insertion?

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2b7ca805834e6bb0344171659432e6197f639099. Independent MIT Rust in
src/node115-order-ring-growth/flat.rs using the current crate lock.

## Reproduce

From repository root with assertions enabled, run
`bash research/work-items/RE-006-node115-order-ring-growth/successor-input/run.sh`.
offline.log records versions, SHA256 inputs, FDE extents, raw selected
instructions, object comparison and fixture hash. Checkout path redacted.
Only Rust reconstruction and static instruction evaluation run.

## Evidence

Both owners at ELF VAs 0x5911890 and 0x5911b30 save order +0xf0 before
maintenance and read +0xdc afterwards. They pass bounds (1,key,2) to
0x4dce580 at owner+0xde. On a flat map 0x4dce692 calls 0x57f2e20.
The two setbe predicates at 0x57f2e64 and 0x57f2e6c and equality select
at 0x57f2e70 use unsigned descending dword then ascending qword.
Equality is consumed. The range ends at length, with two physical spans
of 24-byte rows. The first next at owner+0xe8 enters 0x4e188f0 and
returns pointers to key and payload (+16) or a null key. Only the key
pointer controls selection. On hit the tag becomes one, even for payload
zero. On miss both words at level +0x20 and +0x28 are forwarded.
The two stack words are sampled at the calls to 0x58df360 and 0x58df790.

## Implementation and comparison

Previously tracked-append supplied a synthetic lookup result. The new
Levels::insert_input returns the pair before tracking changes the map.
The evaluator follows the actual constructor, partition and iterator
without hooks for these three functions. Level maintenance supplies
synthetic post-maintenance maps. Key construction, lookup, copy, shared
insert and tracking remain stubs. check.rs verifies physical splits and
compares both Rust representations against each flat trace. The Rust
tree case assumes equivalent ordering. Target tree construction remains
unvalidated here. Earlier priority-range helper matches stand separately.

## Results and limitations

17 tests passed. Across both owners 1,508 hits and 3,082 fallbacks agree,
including 1,680 wrapped layouts. Corrupting either stack word is detected.
Two optimized builds agree on after, 383 bytes versus the 390-byte FDE.
No masking, new registration, call/data closure or gate requested.
Next verify cache initialization when the owner bypasses tracking.
