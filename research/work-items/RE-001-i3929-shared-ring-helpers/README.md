# RE-001 #3929 · Pair three wrapped and direct map releases by callee identity

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

Each 275-byte wrapper has a 271-byte counterpart. The wrapper
shifts rbx by six on both exits. The direct cleanup shifts r14 by
six. The error jump moves from +78 to +66. Pairing by length alone
is ambiguous. Matching the deque and tree callees yields exactly
three pairs. The verifier checks the non-table destinations across
each pair and rejects a collapse to fewer than three ring helpers.
The direct decoder and its wrapper need not have the same source
name. A separate reconstruction of each element drop could further
distinguish the three 64-byte layouts.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x301d8b0 | 0x31a2bd0 | 3 | 0x658590 | 0x458ca60 | 0x3939710 | 64 |
| 0x30209e0 | 0x307e800 | 3 | 0x658948 | 0x458ca60 | 0x3939710 | 64 |
| 0x301ec90 | 0x3139540, 0x33b2130 | 6 | 0x65876c | 0x458c7f0 | 0x393eea0 | 64 |
| 0x3022080 | 0x33aed00 | 3 | 0x658b5c | 0x458c7f0 | 0x393eea0 | 64 |
| 0x301f4e0 | 0x3124800 | 3 | 0x65884c | 0x458c2b0 | 0x393a980 | 64 |
| 0x3022840 | 0x3063760 | 3 | 0x658c58 | 0x458c2b0 | 0x393a980 | 64 |

Run `python3 research/work-items/RE-001-i3929-shared-ring-helpers/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

1488/1638 raw bytes and all 1470 fixed bytes agree. Check 42 placements and 1638 mutations.
The probe does not execute the node or establish equivalence of callees.
