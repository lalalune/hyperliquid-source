# RE-001 #3929 · BookOrders entry sequence visitors

Which collection does the 272-byte stride at 0x2686030 serve? Linux x86-64
node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 011ddfc9aed5f3c060defcd794607b3262ba68b0.
Orderbook allocation, dependency vendored-crates. Static analysis only.

## Evidence

Three empty-attribution S3 records. Addresses are ELF VAs, ends exclusive.
The comparison uses decoded .eh_frame extents and full compiler STT_FUNC bodies.

| S3 | Range | Direct call site | LSDA | Raw equal | Equal outside RELA |
|---|---|---|---|---|---|
|26247|0x2686030..0x26862dd|0x1ab9665|0x22ba28|632/685|629/629|
|26278|0x268a220..0x268a4c6|0x1ab9960|0x22beb0|625/678|622/622|
|26210|0x2681530..0x26817d6|0x19f98b0|0x22b538|625/678|622/622|

* At 0x1b691dc and 0x1b6a6f9, RIP-relative loads reference BookOrders
  (0x5ed698, length 10). Calls at 0x1b691e3 and 0x1b6a710 reach
  0x17deff0. Calls there at 0x17df2b8 and 0x17df4ba reach 0x1ab94b0,
  the sole direct caller of the first two visitors.
* The parallel loads at 0x1adbb6c and 0x1add089 precede calls at
  0x1adbb73 and 0x1add0a0 to 0x17ef280. Its 0x17ef548 and 0x17ef74a
  calls reach 0x19f9400, the direct caller of the third visitor.
  [census.json](census.json) records these xrefs, actual operands,
  raw mismatches, FDEs and compiler symbols.
* The first visitor limits initial allocation to 0xf0f entries
  (floor of 1 MiB / 272), skips allocation on zero and copies 0x110
  bytes per successful row. At 0x26860f7 and 0x26860fe it takes
  addresses of Entry (0x5edf48) and the two-name array at 0x642ee70.
  The 0x2686105 call targets 0x17b4900. The compiled and target name
  arrays agree in both lengths and both referenced bytes, v and o,
  through absolute object relocations and ELF RELATIVE slots.
* The other two visitors use serde_core's SeqDeserializer over copied
  bytes with rmp-serde errors. They reach different u8 error helpers
  at 0x2405aa0 and 0x2405f00. The count overflow paths load 0x642e2b8,
  which resolves through 0x4366e1 to serde_core/src/de/value.rs.
  Both compiler and target Locations specify line 1096, column 17.
  The build prefixes and lengths differ. The replay checks each suffix
  and the coordinates, omitting the build-specific anonymous symbol hash.
* Growth slots 0x64e5a38 and 0x64e5a30 both resolve to 0x43bbd40.
  It passes alignment 8 and size 272 at 0x43bbd66. At 0x268622c the
  error loop skips tag 2, frees eight-byte elements at row offset 80
  and conditionally frees 32-byte elements at offset 120. On growth
  unwind the temporary at +32 goes to 0x26b5b60 (offsets 48 and 88)
  unless tag 2, then 0x26aaf10 handles the vector.

## Implementation and comparison

The callers and Entry data support the BookOrders slab inference in
[the earlier book model](../RE-008-node115-vendored-p02-decoders/harness/l/src/book.rs).
[probe.rs](probe.rs) uses representative fields, two Option keys and
a 240-byte core. The first build retaining only Vec<Entry<BookOrder>>
produced 680 and 652 bytes. Its landing pad dropped the entire Entry.
Retaining Vec<OrderCore> as a second Rust root recovered the conditional
core drop. The variant mapping to vacant and occupied and the remaining
field meanings are hypotheses. This probe cannot decode a full book.

Two builds produce identical sets of 14 probe objects. Two compiler
bodies cover three distinct FDEs. Zero raw-equal, three relocation-qualified,
zero unmatched in this selection. [bodies.bin](bodies.bin) preserves each
unmodified comparison input. Only 42 four-byte PC32, GOTPCREL or PLT32
object fields with addend −4 are excluded. The replay checks every target
destination independently and rejects each redirected operand, an opcode
change, truncation, LSDA damage and CFI damage. LSDA lengths are 32, 44
and 44 bytes. CFI compares after trailing DW_CFA_nop padding.

Each body has six matching shapes in the FDE scan. The other SeqAccess
shape at 0x267d940 already has S3 attribution. It and eight shapes outside
the lane receive no credit here. The two SeqDeserializer visitors have
different u8 calls and GOT slots, so a single linked object cannot establish
both sets of bindings. Callee implementations, error vtables, exact
source paths, CIE/personality linkage, indirect callers, the distinction
between spot and perpetual books and complete component identity remain
open. Next trace the asset readers in the two enclosing Book visitors.
No first-party credit or gate change.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(LLVM 22.1.2), serde_core 1.0.229 and rmp-serde 1.3.0. From repository root,
the script builds the locked global-votes harness offline for dependencies,
then emits ThinLTO objects with a no-op linker. No probe or captured
executable runs. Flags and input hashes are in census.json. See
[offline.log](offline.log) for the compact result.

```sh
p=research/work-items/RE-001-node115-book-entry-visitors
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2686030 --stop-address=0x26862dd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x268a220 --stop-address=0x268a4c6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2681530 --stop-address=0x26817d6 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate to refresh comparison files and --register to register
through register_census_delta in dep-vendored-crates-05. Run make catalogue
after registration.
