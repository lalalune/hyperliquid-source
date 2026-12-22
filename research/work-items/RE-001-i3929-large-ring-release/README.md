# RE-001 #3929 · Verify the 304-byte ring size on both release paths

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The ordinary exit at +173 and landing pad at +248 multiply
the same capacity by 0x130. The ring call at +159 and iterator
call at +221 distinguish the two ownership paths. The error
arm adds 16 before the jump at +66. The slot size can be
reproduced with an eight-byte key, vector and 34 plain words.
The tail is a layout witness. Its field boundaries require a
separate comparison of the insertion routine.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x301d090 | 0x31baf10 | 3 | 0x658504 | 0x458d960 | 0x393e830 | 304 |

Run `python3 research/work-items/RE-001-i3929-large-ring-release/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

246/271 raw bytes and all 243 fixed bytes agree. Check 7 placements and 271 mutations.
The probe does not execute the node or establish equivalence of callees.
