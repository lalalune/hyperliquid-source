# RE-001 #3929 · Nested vector strides in two #115 map results

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Offline static comparison.

Both 449-byte functions release 56-byte outer buckets. They differ
inside those buckets. At +272 the first advances by 64 and the second
by 56. At +320 the former shifts by six and the latter multiplies by
56. Swapping the two compiler bodies breaks both the advance and size
calculation even when all placement fields are excluded.

| Parent | Cleanup | Table | Inner stride | Unwind vector drop |
| --- | --- | --- | ---: | --- |
| 0x312f760 | 0x3015da0 | 0x657ad8 | 64 | 0x300b890 |
| 0x32bf740 | 0x3016a30 | 0x657c0c | 56 | 0x300bf00 |

Each parent calls its cleanup at +0x794, +0x93e, +0x950 and +0x96e.
Each table has signed displacements selecting offsets 66, 66, 385,
385, 385, 350 and 350. The error path passes the payload address
to 0x3025e80. Two panic locations point into hashbrown 0.15.2
raw/mod.rs at lines 2489 and 169. The layout witnesses follow the
[decoder harness](../RE-008-alt-state-type-decoders/). The labels
Sub and Agent describe probe types only. Identifying the original
records requires tracing the parent's decoding writes separately.

Run `python3 research/work-items/RE-001-i3929-nested-vector-strides/verify.py`
from the root with the indexed target. The locked Rust 1.95.0 build
uses ThinLTO, 16 codegen units and a no-op linker. Symbol comparison
ignores v0 crate IDs, LLVM suffixes and anonymous constant hashes.
The stored bodies are unplaced compiler output. Across 898 bytes
822 match raw and all 818 fixed bytes agree. Check 20 relocation
destinations separately and mutate every byte. The evidence does
not establish helper equivalence or execute the node.
