# RE-001 #3906 · L1Map insertion with two unwind cleanups

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference a237f54e03. Can the separate-entry reconstruction reproduce
the occupied and vacant arms for values requiring destruction, including the
different cleanup edges? Two first-party extents in
`RE-001-node115-foundation-mapped-inventory/inventory.tsv` answer this question.

## Evidence

ELF virtual addresses below. The ranges come from .eh_frame FDEs inside .text.
The script maps through PT_LOAD, decodes to each listed call from its caller's
FDE start and checks the rel32. Caller coverage is bounded to these sites.

| Start to exclusive end | Direct call sites | Raw | Equal outside fields |
|---|---|---:|---:|
| 0x3ce3400–0x3ce365e | 0x2a897f1, 0x369a451, 0x55a0ad1, 0x55a15d1 | 553/606 | 550/550 |
| 0x3ce37d0–0x3ce39c8 | 0x4210d30 | 452/504 | 448/448 |

* The first calls 0x3cd49f0 then tests tag 1. The occupied arm uses stride
  0x38 at 0x3ce3462 or a wrapped ring index times 80 plus 24 at
  0x3ce3537–0x3ce3546. It returns the previous 56 bytes and overwrites the slot.
  On absence, 0x370ad30 or 0x45497f0 inserts and 0x3ce35df produces the
  0x8000000000000001 niche. The two landing pads call 0x3d0d780 on the
  incoming argument or 0x3f3cce0 on the moved stack value.
* The second calls 0x3cd2170. Corresponding strides are 24 and 48 with
  ring value offset 24. Absence calls 0x3707410 or 0x4547d00 and returns
  0x8000000000000000 at 0x3ce3947. The cleanup sites 0x3ce39a0 and
  0x3ce39b5 reach 0x3cef090 and 0x3f1dbf0. Both walk in steps of 352,
  dropping the field at +16 through 0x3d85960. See the existing
  node115-vecdrop-variant records at those two destinations.
* Both bounds checks in each function use "Out of bounds access" at
  0x7c624d and the Location at 0x647dc88. The object and target agree on
  base/src/l1_map/entry.rs, line 64 column 17, including string length.
  census.json contains every object symbol, operand and destination, both
  raw CIE/FDE records per comparison and the 44-byte LSDA for each function.

## Implementation and comparison

insert.rs uses the MIT map and entry modules of
RE-001-node115-foundation-l1map-insert-calls, plus the compile-only allocator
adapter from RE-001-node115-l1map-sampler. The key is modeled as 20 bytes.
A nested map with three trailing words and a vector of 352-byte rows are layout
witnesses. Neither the domain types nor the inner fields are identified.
Keeping map and entry in separate modules allows ThinLTO to retain two copies
of the same drop glue with distinct suffixes. A prior single-module probe
produced 586 and 492 bytes. This build uses 256 codegen units as a partition
setting. The target's original build settings are unknown.

Two clean rustc 1.95.0 builds reproduce the same two FUNC sections,
relocations, symbols and unwind comparisons. bodies.bin concatenates unlinked
object bytes. Of 1,110 bytes, 1,005 are raw equal. All 998 outside the 28
four-byte RELA fields match. Kinds 2, 4 and 9 use addend -4. Every linked
displacement resolves to the recorded address. The comparator checks the
panic and personality slots, unwind PLT, CIE and CFI programs and exact LSDA.
Only 0x3ce3400 adds coverage (606 bytes, 553 raw, 550 outside 14 fields).
Main registered 0x3ce37d0 during this work as node115-foundation-a-vector-insert-3ce37d0.
That independent build is a positive control here with zero additional credit.

The system allocator control still produces 504 bytes and 14 relocations
for the vector. At +0x1d9 it calls _Unwind_Resume instead of panic_in_cleanup,
and its LSDA differs. Both short and long bodies and one bit flip at every
byte position, including operands, are rejected. The three host tests cover
replacement at the promotion boundary, insertion and replacement in a tree
and invalid occupied indexing. They exercise the reconstruction only.

## Reproduce

From the repository root with rustc +1.95.0, capstone and pyelftools as in
offline.log. Direct rustc builds use only the sysroot and listed sources.
No Cargo graph is needed. Only the host tests execute. No target or probe
shared library is run.

```sh
p=research/work-items/RE-001-node115-l1map-insert-cleanup
python3 "$p/census.py"
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Initial publication used census.py --write, register.py --write and make
catalogue. The two scripts default to checking the committed records.

## Limitations

One entry helper is 1096 vs 1004 bytes. Both ring insertions are one byte
short. Row and vector drop helpers are respectively 39 vs 171 and 92 vs 194
bytes in this build. Even equal sizes for the second entry and the two tree
insertions do not prove helper identity. No separate credit for those helpers,
caller bodies, global placement, vtables or whole ELF. No gate change.
Next compare the row drop shape with the separate 0x3d0d780 and 0x3f3cce0
MapOrDeque witnesses and recover the inner layout.
