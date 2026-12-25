# RE-009 #3923 ABCI history tree destructor edges on exhaustion

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 5937d964f96a08e2f63561ce9e4283ded7dec3fb. Static ELF VAs.

## Reproduce

From the repository root with Python 3.12.3 assertions enabled,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. Compile only.
The allocator in ../history-iterators/layout.rs cannot allocate.
No dependencies added. Never link the object or run the node.

    set -eo pipefail
    p=research/work-items/RE-017-node115-digest-reference-handoff/history-tree-object
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui

Proof of change: ../history-wrapped-object stopped at flat alternatives.
For tree alternatives the two PLT32 fields at +0x91 and +0x157 of the
428-byte Nested section select distinct 403 and 387 byte IntoIter drop
sections. The 362-byte target FDE at 0x57db080 calls 0x51dfbc0
and 0x51dda90 at +0x96 and +0x136. Each target iterator spans 938
bytes. Its caller repeats while the first output word is nonzero.
On exhaustion Rust handles cleanup within the destructor, including
a final tail jump. Both routes follow the first child then parent
links and issue zero-flag releases through the modeled release ABI.

Runtime logs: results.log contains readelf FDE bounds, complete bytes,
hashes, visited offsets, source relocations, flags and a sample trace.
The ELF RELATIVE at 0x64df4a0 selects 0x635de30. Object release
references use GOTPCREL with addend -4. The binding is a hypothesis.
No allocator implementation comparison or byte normalization.

## Implementation and comparison

Test results: two builds agree on all extracted records. Decoded static
paths agree on 361 pairs, 15,124 ordered non-stack reads and 6,498
release triples per side. Each map starts null or at height 0..17
with count zero. The single-child chains probe loop boundaries and
are synthetic, including shapes outside ordinary map invariants.
Checked both 32-byte cursor halves and the remaining count on entry.
For null roots only tags and count are defined. Missing stack payloads
use a sentinel. Push/pop model stack depth, calls use separate register
frames, and volatile integer registers are discarded on return.
The model covers reached operations only. Twelve decoded tag and size
changes fail. Height two alone missed terminal leaf size mutations,
so each control also exercises height zero when needed.

## Results and limitations

All three paired extents differ. No aligned comparison, registration
or gate. The Rust types are layout witnesses. Exception paths and
populated iteration are outside this result. Next trace both +0x2e
LazyLeafRange relocations through cursor advancement on populated trees.
