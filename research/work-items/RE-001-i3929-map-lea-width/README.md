# RE-001 #3929 · Distinguish five-word and nine-word map rows via LEA

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The two 273-byte routines both shift by three at +173 and +249.
The following LEAs add either four or eight copies to the shifted
capacity. Thus both paths release 40 bytes per row at 0x3017e50
and 72 bytes per row at 0x301c9a0. The verifier checks both LEAs,
rejects the swapped compiler sections, and traces both tree and
deque calls. No original field type follows uniquely from the
width. Matching the two tree helpers is a separate next step.

| Cleanup | Parents | Calls | Error table | Deque | Tree | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x3017e50 | 0x32b3af0 | 3 | 0x657e20 | 0x458dcb0 | 0x393dc20 | 40 |
| 0x301c9a0 | 0x32bb470 | 3 | 0x65845c | 0x458ea60 | 0x393dd50 | 72 |

Run `python3 research/work-items/RE-001-i3929-map-lea-width/verify.py`
from the indexed root. The probe follows the separate iterator and
deque consumers of RE-001-node115-json-row96. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

496/546 raw bytes and all 490 fixed bytes agree. Check 14 placements and 546 mutations.
The probe does not execute the node or establish equivalence of callees.
