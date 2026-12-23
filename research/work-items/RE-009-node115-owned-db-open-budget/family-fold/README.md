# RE-009 #3910 · Family conversion iterator and panic data

Storage, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 992a4ccec4c8f806c708d31725880af3162f3bfd. Independent MIT fixture
pairs.rs combines with the allocator and owner from ../iterator-release.
Standalone rustc with alloc. No dependencies added or Cargo.lock changes.

## Evidence

Change types: non-ui

Proof of change: The catalogue already compares these three dependency
windows individually (rust-vendor-w5, w4-thinlto and coll-w12 respectively).
This comparison binds all three from one compilation of the family.rs
wrap_families operation specialized to a word owner. The caller at ELF VA
0x5c417ad enters Map::fold at 0x5c40870. Its three dying_next calls
and both in IntoIter::drop at 0x5c410b0 resolve to 0x5c40d00. Unwinding
from fold reaches that same iterator destructor via 0x5c409b7.
See ../bulk-ownership for the DB caller and pair layout.

The two PC32 operands in dying_next refer to separate 24-byte location
records at 0x64c0ed0 and 0x64c0ee8. Both match the object including
zero pointer placeholders. The object absolute relocations and ELF
RELATIVE entries lead to identical 95-byte navigate.rs slices (target
0x43a956). The object trailing NUL lies outside the Rust string.
Lines 600 and 198, columns 48 and 39 distinguish the two paths.
Both calls use the unwrap_failed slot at 0x64df830.

## Reproduce

Repository root with work/index, Python 3.12, pyelftools 0.33, Capstone
5.0.7, binutils 2.42 and rustc 1.95.0. Build flags in replay.py.
Static ELF inspection and synthetic Rust only.

```sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
python3 $d/family-fold/replay.py | diff - $d/family-fold/offline.log
python3 $d/bulk-ownership/replay.py | diff - $d/bulk-ownership/offline.log
```

## Implementation and comparison

Runtime logs: offline.log contains complete instructions, source bytes,
actual FDE checks, raw differences and every placement. Target RX file
offset is VA minus 0x1000, data.rel.ro minus 0x2000, rodata unchanged.
Each displacement uses the observed address plus object addend minus
field VA. No masks or predicted layout.

Test results: Two builds agreed. Raw fold 330/346, next 914/938,
drop 122/133. Placed 1417/1417 over 18 relocations. Rejected 24
code mutations plus path and column flips for each record. Existing
bulk-ownership comparison unchanged. make verify pending at capture.

No new registration or gate. The probe models logical ownership only.
The surrounding SpecFromIter emitted 343 bytes versus 340 in this build
and the allocator, unwind runtime and panic callees remain external.
Next verify prefix cleanup and its landing pads in the vector collector.
