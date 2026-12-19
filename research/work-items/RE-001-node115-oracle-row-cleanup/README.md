# RE-001 #3906 · Which oracle rows does 0x4532720 release?

Foundation allocation, rust-core dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d1188a2d78b139434588b25b5c7d45e8a0e916e4, static only.

## Evidence

The [reader study](../RE-007-risk-reference-oracle-bin/) reported
953 compiled bytes against 308. The [guard study](../RE-007-risk-reference-oracle-guard-drop/)
located three calls inside [0x30302e0, 0x30305e4). The checker decodes
from that FDE start to 0x3030350, 0x303035b and 0x303057f. It also
checks 0x3cd33a0, 0x3cd33ab and 0x3cd34dc inside the separate
[entry](../RE-008-i3928-l1map-entry-3cd31a0/) at [0x3cd31a0, 0x3cd354c).
These are two selected callers. All coordinates are ELF VAs.

In [0x4532720, 0x4532854), RSI is the element count. Zero at 0x4532732
bypasses the loop. RDI points at the first row. The loop advances 72
bytes at 0x4532763. At 0x453277c it loads the word at +16 of each row.
Negation overflow selects tree storage. The ring arm frees capacity
times 48 at 0x45327e0, except for zero capacity. The tree arm calls
0x3904b80 at 0x4532806 until the result word is zero. On unwind the
remaining elements go to 0x4531d90, one per call at 0x453283c.

The [compiled search](../RE-007-risk-oracle-tree-search/) supports a
16-byte reference key with a 56-byte value, correcting the earlier
20-byte hypothesis. [cleanup.rs](cleanup.rs) uses that key and the
repository's node115-base L1Map. It places the nested map first in
the value. A 20-byte inner key and three words model the 48-byte row.
Neither the plain words nor the nominal inner types follow from drop
alone. No captured code runs.

## Implementation and comparison

Two clean Rust 1.95.0 ThinLTO builds agree. One new STT_FUNC and
complete FDE, zero raw-equal bodies, one relocation-qualified and zero
unmatched within this denominator. [bodies.bin](bodies.bin) matches
288/308 raw and 288/288 outside five four-byte fields. All 308 bytes
match after placement. No second FDE of that length matches outside
the fields. CIE (32 bytes), FDE (84) and LSDA (28) agree after
placement. There is no vtable call.

All addends are -4. The three PLT32 fields at +231, +285 and +298
bind to 0x3904b80, 0x4531d90 and the checked _Unwind_Resume PLT entry.
The two GOTPCREL fields at +194 and +304 select the sized free and
panic-in-cleanup slots. The verifier checks their RELATIVE targets
and the personality slot. The already registered single-row cleanup
also matches (163/171 raw, 163/163 outside operands), including the
same iterator symbol. The iterator itself remains open at 671 vs 938
bytes. No credit for either helper, the entry or a component gate.

Retaining IntoIter::next and limiting ThinLTO imports to 45 instructions
reproduces the slice. With limit 80 the slice expands to 934 bytes.
This does not establish original build flags. The checker rejects a
byte shift, short and long extents, each single low-bit byte mutation,
and each wrong symbol, kind or addend. [census.json](census.json)
preserves the target, controls, helper bytes and all operands.

## Reproduce

From repository root on Linux x86-64 with work/ available, run the
following. [census.py](census.py) reuses the [entry comparator](../RE-001-node115-l1map-vote-order/census.py)
and lists the rustc options. There are no Cargo dependencies. The
static cdylib uses the MIT allocator model from
RE-008-node115-l1map-entry-layouts. Only that build permits unresolved
imports. Tests use the system allocator and cover empty, ring and
tree cases. [offline.log](offline.log) gives inputs and results.

```sh
p=research/work-items/RE-001-node115-oracle-row-cleanup
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial export used census.py --save, register.py --write and make catalogue.
Next compare the iterator with a build retaining the tree navigation helpers.
