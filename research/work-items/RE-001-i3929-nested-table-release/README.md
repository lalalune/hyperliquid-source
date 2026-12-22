# RE-001 #3929 · Verify normal and unwind strides for a nested 120-byte bucket

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

A comparison against 0x30138b0 fails only at +201, +223,
+344 and +366. The differences select both cursor increments
and both capacity multipliers. Check the two calls to 0x3d94d60
and the cleanup call to 0x3017040. The signed jump table selects
the by-reference error arm at +63. A nested map and vector
produce the required size. Recovering the actual field types
requires checking the child releases. The table identifies the
element and vector destinations.

| Cleanup | Parents | Calls | Error table | Helper A | Helper B | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x301d720 | 0x30969b0 | 4 | 0x658574 | 0x3d94d60 | 0x3017040 | 120 |

Run `python3 research/work-items/RE-001-i3929-nested-table-release/verify.py`
from the indexed root. The probe retains the error destructor by address.
It follows RE-001-i3929-slab-row272. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

340/392 raw bytes and all 336 fixed bytes agree. Check 14 placements and 392 mutations.
The probe does not execute the node or establish equivalence of callees.
