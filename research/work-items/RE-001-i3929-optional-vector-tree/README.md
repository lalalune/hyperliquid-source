# RE-001 #3929 · Trace two iterator advances and the optional vector release

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

At 0x30187d0 the first iterator call at +241 and the loop call at
+294 both reach 0x39077c0. The ring release uses five words on both
exits. The nested vector capacity is shifted by three at +339 and
tripled at +343. The error arm at +52 advances the payload receiver
and transfers to 0x3025e80. The probe follows the optional vector
layout in the range-map decoder family. The field names remain
unidentified. Check the iterator producer to identify the row key.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x30187d0 | 0x30cf5e0 | 3 | 0x657ee4 | 0x458c3c0 | 0x39077c0 | 40 |

Run `python3 research/work-items/RE-001-i3929-optional-vector-tree/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

370/402 raw bytes and all 366 fixed bytes agree. Check 9 placements and 402 mutations.
The probe does not execute the node or establish equivalence of callees.
