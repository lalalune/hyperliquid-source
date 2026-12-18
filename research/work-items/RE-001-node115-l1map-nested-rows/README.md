# RE-001 #3906 · Which values does the 136-byte row constructor release?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree f03b751d6a. This packet compares the whole constructor at
0x4dbddf0 and follows its sort, collection, resize and cleanup calls.
Only the constructor enters the foundation shard. No gate change.

## Evidence

The .text FDE spans ELF VAs [0x4dbddf0, 0x4dbe020), file offsets
[0x4dbcdf0, 0x4dbd020) with the 0x1000 load bias removed.
Direct E8 calls at 0x596c09b, 0x59b389d and 0x59c68a0 are instruction
boundaries within FDEs beginning at 0x596bd50, 0x59b35f0 and 0x59c6610.
[census.json](census.json) records extents and exact operands.
[offline.log](offline.log) includes both builds and the call encodings.

At 0x4dbde83 the length comparison with 21 selects a short or long sort.
The loop at 0x4dbdec4 advances by 0x88. It compares words at +0, +8 and
+16, then a byte at +56 and two 16-byte loads at +24 and +40. Equal
neighbors produce 0x8000000000000001 at 0x4dbdf22..0x4dbdf32. The call
at 0x4dbdf35 drops the elements before a conditional sized free. The
check against 64 at 0x4dbdf64 selects the compact or tree path.
These branches fit the unordered L1Map constructor in
[alt-l1map-bulk](../RE-001-node115-alt-l1map-bulk/src/lib.rs).

The vector destructor at 0x5b50710 starts at row offset 0x68, advances
by 0x88 and dispatches to 0x5250060 or 0x585b2c0. The latter walks
two ranges with a 0x60 stride. The per-element cleanup at 0x57dbb30
reads a discriminator at +32 and another at +64. Its tree-side sibling
0x51b7a40 reads them at +0 and +32. Free sizes use shifts by five
at 0x51b7a9b and multiplication by 20 at 0x51b7b14..0x51b7b1c.
These observations motivate a 64-byte key followed by 40 opaque bytes
and a map of 96-byte rows. The inner rows have a 32-byte key and two
maps with 32-byte and 20-byte strides. This is a layout hypothesis.
The field names, integer types, number of enum variants and business
meaning remain unknown.

## Reproduce

Run at the repository root on x86-64 Linux with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
p=research/work-items/RE-001-node115-l1map-nested-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
objdump -d -Mintel --start-address=0x4dbddf0 --stop-address=0x4dbe020 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57dbb30 --stop-address=0x57dbc44 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51b7a40 --stop-address=0x51b7b54 artifacts/node/115/hl-node
```

## Implementation and comparison

[rows.rs](rows.rs) uses the MIT bulk constructor and the composite key
projection from [composite-rows](../RE-001-node115-l1map-composite-rows/).
The replay uses that packet's compile-only allocator driver. Both
rustc builds run in fresh work directories with ThinLTO, 16 codegen
units, optimization level 3 and overflow checks. Only the independent
Rust tests execute. No Cargo graph is assumed. The manifest pins
the shared sources and comparison routines.

[bodies.bin](bodies.bin) is the unplaced STT_FUNC section. The two builds
agree byte for byte and on the full trace. The constructor agrees on
514/560 bytes raw and all 508 bytes outside 13 four-byte relocation
fields. Each zero field requires addend -4, type R_X86_64_PLT32 or
R_X86_64_GOTPCREL, a matching instruction and symbol role, and a signed
target displacement resolving to the specified VA. The replay checks
the GOT relocations and the unwind PLT import. It resolves object-local
section references in the referring codegen unit, including a vector
cleanup whose name also appears in a different object. It compares
the CIE, FDE range, CFI and all 64 LSDA bytes after checking the frame
references and allowing trailing zero CFI padding.

The following helper comparisons receive no registry credit. For the
nine distinct matched helpers, 1,585/1,764 bytes agree raw and all
1,552 outside 53 relocation fields agree. All 224 LSDA bytes agree.

| ELF VA | Role | Raw | Fields |
| --- | --- | ---: | ---: |
| 0x5801b10 | Ring resize | 368/393 | 8 |
| 0x57bcf60 | Resize guard | 157/163 | 2 |
| 0x5b50710 | Vector element drop | 191/215 | 7 |
| 0x585b2c0 | Nested ring element drop | 231/262 | 9 |
| 0x57e12a0 | Nested ring cleanup guard | 86/100 | 4 |
| 0x5b17f00 | Single row drop | 98/115 | 5 |
| 0x4df28d0 | Vector cleanup | 85/100 | 4 |
| 0x4df3a80 | Outer ring cleanup | 193/217 | 7 |
| 0x57de3e0 | Outer slice cleanup | 176/199 | 7 |

The trace also checks the copy at 0x57dd750. It has the same compiled
body and destinations as 0x5b17f00 and is excluded from the totals.
For every qualified pair the replay rejects a short body, a long body
and a low-bit change at every target offset, including all operands.
Rust tests cover nested layouts, unequal key fields, lengths 0, 1,
2, 20, 21, 64 and 65, and a duplicate separated by a distinct key.

## Results and limitations

One selected foundation body is relocation-qualified, zero raw-equal.
Five helpers fail. Insertion sort 0x53ec4b0 agrees on 281/549 raw
bytes. Object and target lengths differ for tree collection 0x51666d0
(465/471), long sort 0x36e3880 (275/305), inner tree drop 0x5250060
(355/201) and inner row drop 0x57dbb30 (155/276). The replay keeps
both hashes for each failure. The helper comparison stops there.
Linked placement, deeper calls, allocator code, other data and vtables
and the component denominator remain open. Next test whether splitting
the two innermost map drop implementations across codegen units
reproduces 0x57dbb30 and 0x5250060 together.
