# RE-001 #3929 · Distinguish two error payload offsets in prefixed map results

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The first two routines load the map word at +8 and advance
the error receiver by 24. Their normal and exceptional exits
both scale the ring allocation by 64. At 0x3022680 the map word
is at +32, leaving space for the error at the front. Its payload
is at +8. The release size is 96 bytes per row on both paths.
Each entry has its own ring and tree destinations. The next
check is to identify the leading words from decoder writes.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x3021ae0 | 0x33258a0 | 3 | 0x658ab4 | 0x458ca60 | 0x3939710 | 64 |
| 0x3022ff0 | 0x32b6ae0 | 3 | 0x658d54 | 0x458c2b0 | 0x393a980 | 64 |
| 0x3022680 | 0x30e1850 | 3 | 0x658c20 | 0x4590880 | 0x393b100 | 96 |

Run `python3 research/work-items/RE-001-i3929-prefix-map-errors/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

766/841 raw bytes and all 757 fixed bytes agree. Check 21 placements and 841 mutations.
The probe does not execute the node or establish equivalence of callees.
