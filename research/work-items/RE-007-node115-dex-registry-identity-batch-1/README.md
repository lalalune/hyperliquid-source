# RE-007 #3920 · Paired DEX scans and row collectors

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main c1b791b53 plus the batch 2 and 3 registry changes.
All coordinates below are ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) includes the four previously covered index lookups in the existing logic check, both new builds, six corruption controls and the crate tests.
- Proof of change: [Comparison](records.json) measures both 384-byte functions, 0x2c774c0 and 0x560f890. [Source](scan.rs) uses the integrated scan loop with projected layouts and call boundaries.
- Runtime logs: [Static comparison and Rust tests](offline.log). No node execution.

From the repository root run

```sh
make fde-index
python3 -B research/work-items/RE-007-node115-dex-registry-logic-byte-matches/verify.py --self-test
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-1/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x2c774c0 --stop-address=0x2c77640 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x560f890 --stop-address=0x560fa10 artifacts/node/115/hl-node
```

## Observations

In the first copy, 0x2c774dc compares lengths and on mismatch passes
5 and Location 0x648b978 to slot 0x64e4ea8. If it returns the loop uses
the shorter length. At 0x2c77548 the first lookup takes the +0x60 field
of a 0x510-byte row and a copied 20-byte key. A missing result selects
0x64fda80 after the initialization check. A nonzero word at +0x20
short-circuits, otherwise 0x2c7758e checks +0x188 of the parallel 0x200-byte
row. Once exhausted, a third lookup and the final +0x20 test decide the
result. The second copy uses two distinct lookup destinations. Both sets
of twelve destinations, including the shared LazyLock references, are
checked independently of masking.

The explicit loop guard and back edge in the crate retain the observed
branch shape. A single while-let loop produced 397 bytes locally. Only
the matching builds contribute bodies.bin. All 672 bytes outside 24
four-byte object PC32, PLT32 and GOTPCREL relocations agree. 686 of 768
raw bytes agree. Of the two windows zero are raw-equal and both are
relocation-qualified. The verifier checks repeat builds and rejects
shifted ends, changed opcodes and changed displacements.

## Limitations

The helper maps, interior mutability, empty state, reporter implementation
and Rust names are projections. The shape and ordering of the calls are
measured. The concrete state types, diagnostic behavior, helper code, data
placement, vtables and integrated ELF remain open.

Before the collector follow-up coverage was six of eight including
0x4201750, 0x42017d0, 0x2753a70 and 0x446b3f0 already registered via
the Wave 5 consolidation. The 139-byte 0x2753a70 performs Exchange
asset division. The two 514-byte collectors at 0x2cf9fd0 and 0x2cfa1e0
were unmatched. The next step was to reproduce the iterator handoff to 0x2375e90 and
0x237eb90 and the subsequent sort and deduplication. No gate change.

## Independent replay

The concurrent [user-state scan packet](../RE-007-node115-dex-registry-user-state-scan/)
landed first in c2990f4fa. Its two window IDs are retained. The integrated
crate loop and the separate iterator implementation produce identical
768-byte compiler outputs, including object relocation placeholders.
Run the two verifiers and compare their outputs with the commands in
the offline log. The crate replay checks each decoded reference and
contributes zero additional registered windows. The two implementations
also show that the machine code alone does not determine the original
source iterator or borrow types.

## #3920 collector follow-up on 0a884d684

The two [collector builds](row.rs) complete the eight requested window
comparisons. Reproduce the [records](collect.json) and six fixture tests
with the commands in the [offline log](collector.log).

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-1/collect.py
objdump -d -Mintel --start-address=0x2cf9fd0 --stop-address=0x2cfa3e2 artifacts/node/115/hl-node
```

The readers at 0x2cf9fd0 and 0x2cfa1e0 set two 88-byte cursor tags
to 3, pass starts and ends of the paired 512 and 1296 byte slices,
zero the position and select the shorter count. The first call after
the optional diagnostic goes to 0x2375e90 or 0x237eb90. The threshold
for insertion sort is 20 rows, with large-sort slots at 0x64e7fa8
and 0x64e7fb0. The comparison against 64 follows deduplication.
The larger result constructs an iterator with end pointer scaled by
48 or 96 and sets a high-bit sentinel. The smaller result sets a
zero head and requests capacity reduction. The cleanup order differs.
The 48-byte path drops the deque first in address order, while the
96-byte path starts with the vector. The verifier checks all 26
destinations and four RELATIVE slots, including both unwind paths.

The [crate](../../../src/dex-registry/src/scan.rs) uses the quotient
and remainder label rules in the [category](../RE-015-node115-perp-category-projection/)
and [wide row](../RE-001-node115-registry-row-labels/) analyses.
At 0x2319db8..0x2319e6e the wide reduction compares lengths and bytes,
exchanges the two equal-key rows, then destroys the older payload.
Both projections retain the last row in each supplied run. The large
sort model uses stable order for testing. Native large-sort tie order
is unresolved. Tests avoid relying on an ambiguous large-sort survivor.

Rustc 1.95.0 uses four codegen units and disables branch folding for
row.rs. Two units in the exploratory wide build left stack offsets
+473 and +494 reversed. The explicit return temporary preserves the
observed moves. These are local reproduction choices. Each complete
514-byte window agrees at 464 bytes raw and all 462 outside the
13 four-byte PC32, PLT32 and GOTPCREL fields. Zero raw-equal windows,
two qualified only, zero unmatched. The clean rebuilds match each
other, and 32 corruptions of extents, opcodes, cleanup offsets and
references fail. collect.bin contains only compiler output.

The private cursor states, opaque payload fields, map types, unused
layout regions and diagnostic are projections. The outlined helper
bodies, linked placements, data, vtables and ELF remain open. The
registry attribution groups the requested paired scans by behavior.
[Batch 3](../RE-007-node115-dex-registry-identity-batch-3/) records
the Exchange context separately. No source ownership or identity gate
is inferred. Next compare the individual reductions at 0x231ab80 and
0x2319d50.

## #3920 wide reduction and drop follow-up

The [reduction build](reduce.rs) uses the integrated dedup_labels
implementation with the [72-byte projection](annotation.rs).
Run the same collect.py and crate test commands shown in the
[replay log](reduction.log). The verifier builds the allocator using
the batch 2 Cargo.lock, then compiles the reduction with four codegen
units and its drop helper with one. Both clean builds run offline.
The two original collector bodies are unchanged.

At 0x2319d50 the two reductions each compare through the bcmp import
at 0x64df9f8, free an owned key via slot 0x64df4a0, then call
0x2311360. The drop helper releases the first buffer at +0, handles
the optional buffer at +0x30 for positive capacity and iterates
24-byte elements from the vector at +0x18. It finishes with a tail
transfer to the same deallocator. The declaration order of the
projection follows destruction order. With the vector declared before
the optional field the destruction order differed. These offsets and
drops constrain the representation but do not determine UTF-8 validity
or the original Rust names. Disassemble the measured ranges with

```sh
objdump -d -Mintel --start-address=0x2319d50 --stop-address=0x2319fd8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2311360 --stop-address=0x23113fd artifacts/node/115/hl-node
```

The two added FDEs agree at 624/648 and 141/157 raw bytes. All 765
bytes outside ten PC-relative fields agree. The verifier checks the
object relocation symbols, the decoded target destinations, dynamic
import and allocator slot. The combined collector file covers four
qualified windows, zero raw-equal and one unequal extent, with 48 rejected
controls. These are separate compilations. A single integrated build,
the allocator body, code placement and whole ELF remain open. The
48-byte row reduction in the four-unit trial produced 491 bytes versus
498 at 0x231ab80. Both extents are registered without a shared mask or
aligned credit. Vec::dedup_by is attributed to rust-alloc and drop_in_place
to rust-core. Neither helper counts toward first-party DEX bytes. No
ownership or identity gate change.
