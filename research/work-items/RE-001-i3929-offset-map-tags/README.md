# RE-001 #3929 · Locate three tag offsets in four 96-byte map row decoders

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

All four functions compare a dword with two before entering
the error path. The first two read the tag at zero, the third
at +32 and the last at +64. The respective map words are 40,
72 and 104 bytes from the receiver. The 104-byte case also
crosses the short displacement limit on later fields, accounting
for its larger code size. The four builds share the 96-byte row
scale. Verify that the zero and 32-byte prefix objects cannot
stand in for one another. The prefix contents remain unknown.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x301fd60 | 0x3149740 | 3 | 0x6588a0 | 0x458c6e0 | 0x393a200 | 96 |
| 0x3021c00 | 0x3187480 | 3 | 0x658ad0 | 0x458cd30 | 0x393cba0 | 96 |
| 0x3023d50 | 0x3281870 | 3 | 0x658ec0 | 0x458cd30 | 0x393cba0 | 96 |
| 0x3022da0 | 0x30e64f0 | 3 | 0x658d00 | 0x458c6e0 | 0x393a200 | 96 |

Run `python3 research/work-items/RE-001-i3929-offset-map-tags/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

991/1091 raw bytes and all 979 fixed bytes agree. Check 28 placements and 1091 mutations.
The probe does not execute the node or establish equivalence of callees.
