# RE-002 · Earlier recursive entries and sibling queue destructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These seven previously registered Rust alloc recursive insertions
retain compiler relocations in the earlier byte windows. Rebuild four
Rust 1.95.0 ThinLTO specializations. The original [source](source-code.bin)
hashes agree with all seven registry rows. Applying every compiler
field increases raw equality from 22,047 bytes to 23,460 of 23,460
[linked bytes](linked-code.bin) without a mask.

## Independent references

* [Replay](rebuild.py) excludes all seven measured FDEs from its
  witness reader. Check the complete disjoint entry sections for
  [L1Map pairs](../RE-001-node115-l1map-pairs/README.md) and resolve
  their direct insert_recursing edges. For the eight corresponding
  dispatches verify the entry and separate queue calls. The entry
  witnesses agree on allocation, shared panic calls and local
  assertion data. Resolve remaining imports and sysroot calls from
  the earlier anchor table. Check each block of eight neighboring
  Location records and its matching source literals.
* The initial object lookup by section and length hit two aliases.
  Resolve the symbol by its canonical compiler name and check
  section bytes independently through both object readers.
* Five recursive sections have seven destructor calls each. The
  separate 289- or 296-byte queue on the dispatcher has the same
  compiler destructor symbol. Check that queue's complete compiler
  section, each direct branch and the destination's 139-byte extent.
  Use its destructor for all seven recursive calls. No destructor
  operand from a measured body enters the predictions. This check
  does not depend on the inferred drop routing of earlier tree
  placement packets.
* Preserve each dispatch, queue, entry and compiler field in
  [the report](linked-comparison.json). The recursive function at
  `0x4c37f80` has two corresponding dispatchers and is counted once.

## Checks

Construct all predictions before reading the measured sections.
Apply 229 GOTPCREL, 91 PC32 and 42 PLT32 fields. All 362 individual
field perturbations by eight fail in 374 bytes combined. Each
one-byte body shift fails. Verify the unwind profiles including
780 LSDA bytes.

```sh
p=research/work-items/RE-002-node115-l1map-recursive-queues-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved object sets with `--objects` reproduced the same hashes.
Separate checks rebuilt every field and verified the original IDs,
source and target hashes and witness exclusion. The two focused
collection tests passed. This does not establish every recursive
type or caller. No captured executable was run.
