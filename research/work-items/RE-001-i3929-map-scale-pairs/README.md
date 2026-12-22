# RE-001 #3929 · Separate shift and multiply releases in four equal-length maps

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

Four 271-byte FDEs split into two pairs. The first pair shifts
r14 by five at +173 and +248, releasing 32 bytes per row. The
other pair multiplies r15 by 152 at those sites. Each pair reuses
the same deque and tree targets with different tables and parents.
Swapping the two compiler bodies fails outside relocation fields.
The 152-byte layout is one witness only. Recovering the meaning of
the trailing words requires evidence from the producer.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x301d610 | 0x31205b0 | 3 | 0x658558 | 0x4590c70 | 0x393fa50 | 32 |
| 0x3021170 | 0x3347ed0 | 3 | 0x6589d4 | 0x4590c70 | 0x393fa50 | 32 |
| 0x300b6d0 | 0x30bab90 | 3 | 0x656ae0 | 0x458e210 | 0x393e140 | 152 |
| 0x301e4a0 | 0x33731f0 | 3 | 0x658670 | 0x458e210 | 0x393e140 | 152 |

Run `python3 research/work-items/RE-001-i3929-map-scale-pairs/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

983/1084 raw bytes and all 972 fixed bytes agree. Check 28 placements and 1084 mutations.
The probe does not execute the node or establish equivalence of callees.
