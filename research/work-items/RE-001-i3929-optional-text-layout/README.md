# RE-001 #3929 · Locate the optional allocation inside a 48-byte tree value

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The ring uses 56-byte rows at +185 and +375. The tree
iteration advances through 0x3905df0 at +237 and +294. At
+314 and +318 the index is multiplied by three then sixteen.
Within each 48-byte value, capacity is read at +16 and the
pointer at +24. The absent arm skips the allocation. The
probe uses Option<String> as one witness. String semantics
are unproven. A comparison of the writer could identify the
payload type.

| Cleanup | Parents | Calls | Error table | Helper A | Helper B | Row bytes |
| --- | --- | ---: | --- | --- | --- | ---: |
| 0x3021340 | 0x31e9fc0 | 3 | 0x658a0c | 0x458f2f0 | 0x3905df0 | 56 |

Run `python3 research/work-items/RE-001-i3929-optional-text-layout/verify.py`
from the indexed root. The probe retains the error destructor by address.
It follows RE-001-i3929-slab-row272. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

363/395 raw bytes and all 359 fixed bytes agree. Check 9 placements and 395 mutations.
The probe does not execute the node or establish equivalence of callees.
