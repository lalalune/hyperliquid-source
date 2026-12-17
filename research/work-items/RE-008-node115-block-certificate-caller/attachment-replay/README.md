# RE-008 #3926 ordered attachment release replay

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 61a87d112d6fa6881cc60ea52d7321fb65c213c5. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/attachment-replay/check.sh`.
[Offline log](offline.log) records source identities, versions, ELF bytes,
object comparison, locked caller debug and release tests and differential
result. The preceding [outer comparison](../attachment-release/README.md)
is rebuilt, including its relocation and corruption checks. Only new Rust
runs, with recording storage callbacks. No captured code or network.

## Evidence and change

Previously adapt_retained emitted AttachmentContents as one opaque event.
src/node115-certificate-caller now exposes AttachmentList::adapt to expand
that event. It preserves transfer and nonfinal paths, uses shared pool
indices to model aliased pointers and emits actual storage arguments.
The [outer FDE](../attachment-release/offline.log) at 0x5a8b3e0 decrements
each child at entry +32, calling through r12 at 0x5a8b425 on zero.
The helper at ELF VA [0x5a8e7c0,0x5a8e7f9) consumes the slot address.
Nonzero capacity at +16 releases +24 data before the weak decrement.
The list storage follows children and precedes outer owner storage.

Two identical rustc 1.95.0 -O builds of bytes.rs give a complete 57-byte
FUNC. Raw 51/57, 49/49 outside GOTPCREL at decimal offsets 21 and 51.
Placing both against 0x64df4a0 (0x635de30) gives 57/57 without masks.
All 57 one-bit mutations failed equality. Already credited in foundation
as node115-w2-thinlto-5a8e7c0. Do not register again.

## Results and limits

The differential harness links the two verified Rust objects to a storage
recorder using ordinary host linking. All 31 sequences over two owners
through length four crossed with 256 choices of strong surplus, weak
counts, capacities and list spare space passed. All 7,936 cases compare
ordered addresses, sizes, flags and surviving counter values. The crate
passed 23 tests per profile including successful transfer, shared list
and interleaved last-reference order. Valid logical snapshots only.
These are local Rust comparisons under isolated ownership assumptions.
No allocator, concurrent, unwind, whole-node or full gate claim.
Next examine the adapter's validation unwind edge at 0x5b2b5cc.
