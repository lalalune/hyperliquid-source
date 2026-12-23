# RE-005 #3917 bridge invalidation token storage

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 5341ef82a4d0628381877a166a65be4b2dab6ebc. Independent MIT Rust in
src/node115-bridge-request-abi/src/invalidation.rs.

## Reproduce

From repository root with Rust 1.95.0 and Python 3.12, assertions enabled,
run the following offline. The first command runs only the new Rust probe
and static Python analysis. The second replays the existing ABI regression
and runs locked offline Cargo tests in debug and release.

```sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
bash "$d/invalidation-token-storage/run.sh"
bash "$d/invalidation-native-array/run.sh"
```

## Evidence

Change types: non-ui
Test results: Opt 0 and 3 each matched 18/18 traces, including full poisoned destination buffers, allocations and source releases. Three instruction mutations changed results. Existing ABI replay matched 8504/8504 bytes per build and 21 tests passed per Cargo profile.
Proof of change: Previously encode projected final tuple bytes directly. array_token now reconstructs the intermediate owning array, partial writes and distinct capacity and allocation errors. The successful probe also checks payload order against encode.
Runtime logs: [Static comparison](offline.log) and [regression results](regression.txt).

The log includes full FDE bytes at ELF VAs 0x3da7c40..0x3da7d5b and
0x3d3a240..0x3d3a35f (exclusive ends). See sibling invalidation-fold-relocations
for direct call bytes. Static interpretation starting at 0x4526230 with
tag 7 stops at 0x3da7c40 for lengths 0, 1 and 3. The vector at RSI
has capacity equal to length despite seven spare source slots. Nonempty
payloads match at a different address. The empty pointer is 1.

Replay the conversion separately with synthetic addresses. Each row starts
with count, capacity, source address, heap base and zero-based failed allocation
index (99 for success). After events come the 40-byte return region and all
allocated blocks in order. Unwritten bytes retain a5. Token names are inferred.
At 0x3da7c80 the limit is floor(i64::MAX / 40), tighter than the dispatcher's
32-byte clone bound. Overflow enters the error handler with zero alignment.
RSI comes from incoming R12 on this edge and is excluded. Null array and
payload allocations instead report (8, 40*count) and (1, 32). Huge synthetic
counts stop before any payload access. The fold writes tag 1 and capacity,
pointer and length at offsets 8, 16 and 24 per 40-byte slot. The source
release uses capacity times 32 even with zero length and nonzero capacity.
The outer tag is 8, and zero length uses pointer 8. Mutations change inner
and outer tags and decrement the count threshold.

## Limits

The storage interface models detached memory and assumes valid allocation
addresses. MissingMessages is a snapshot error. The interpreter uses the
existing RE-011 bridge request ABI harness with synthetic allocator hooks.
No captured execution, signing, allocator identity, unwind equivalence,
new comparison window or gate claim. Next trace the partial-length guard
and drop sequence on unwind separately from error entry.
