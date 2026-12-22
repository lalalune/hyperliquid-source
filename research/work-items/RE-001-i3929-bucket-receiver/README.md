# RE-001 #3929 · Which address reaches the #115 element destructor?

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The first loop passes the address eight bytes into a bucket. The
second passes its start. Both use the same element helper on their
normal and unwind paths. Each scales capacity by its own cursor
increment on both exits.

| Parent | Cleanup | Table | Stride | Element | Vector |
| --- | --- | --- | ---: | --- | --- |
| 0x331edb0 | 0x301e170 | 0x658600 | 56 | 0x392ffe0 | 0x30176f0 |
| 0x3216f80 | 0x3013710 | 0x65765c | 152 | 0x3d91580 | 0x30089e0 |

Each parent calls its cleanup at +0x794, +0x93e, +0x950 and +0x96e.
The two sets of seven signed jump displacements match the objects.
Both error arms advance by 16 before jumping to 0x3025e80.
The earlier windows 0x18960f0 and 0x188bc90 instead differ at
+64 and +65 when compared with the corresponding object.

The decoder harness under RE-008-alt-state-type-decoders supplies
layout hypotheses. The probe keeps the value destructor observable.
The 56-byte loop also compiled with a set of u64 instead of 20-byte
elements. Identifying the original key requires a separate check of
the child helper. No type identity or helper equivalence is claimed.

Run `python3 research/work-items/RE-001-i3929-bucket-receiver/verify.py`
from the indexed root. The locked offline Rust 1.95.0 build uses
ThinLTO, 16 codegen units and a no-op linker. V0 crate IDs, LLVM
suffixes and anonymous constant hashes are omitted from labels.
702/806 raw bytes and 694/694 fixed bytes agree. Resolve 28 operands
separately and mutate every byte. No node code runs.
