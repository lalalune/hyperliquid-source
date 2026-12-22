# RE-001 #3929 · Determine the tagged table capacity multiplier

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The initial comparison tests the dword against two. The first
error arm advances the receiver by 16 and tail-calls 0x3025e80.
The body at 0x187e4d0 instead differs at +40 and +41. On both
normal and unwind exits, the shift by four is followed by a
threefold LEA. A 16-byte layout misses that second step. Both
paths release 48 bytes per bucket. The probe uses an optional
word in front of a map as one witness. Field identity remains
open. The table lists the release slot and overflow destination.

| Cleanup | Parents | Calls | Error table | Helper A | Helper B | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x3005e90 | 0x312a930 | 4 | 0x65631c | 0x64df4a0 | 0x1681da0 | 48 |

Run `python3 research/work-items/RE-001-i3929-tagged-table-size/verify.py`
from the indexed root. The probe retains the error destructor by address.
It follows RE-001-i3929-slab-row272. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

225/260 raw bytes and all 224 fixed bytes agree. Check 9 placements and 260 mutations.
The probe does not execute the node or establish equivalence of callees.
