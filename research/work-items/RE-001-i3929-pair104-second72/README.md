# Consecutive 104-byte and 72-byte map rows

RE-001 #3929. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Register only the two 266-byte drops.

| Start | Parents | Calls | First cursor | Second tree | Unwind |
| --- | ---: | ---: | --- | --- | --- |
| 0x23038a0 | 18 | 36 | 0x24444f0 | 0x2477960 | 0x22fd5c0 |
| 0x594d070 | 7 | 8 | 0x51dfbc0 | 0x524b280 | 0x5947d60 |

The first capacity scales by 104 at +33. At +163 the code reads a
second capacity 32 bytes into the object. Multiplying by eight then
nine gives 72. The unwind helper repeats those operations and jumps
to the same second tree. Swapping the two releases preserves the masked
comparison but changes placements 1, 2 and 4 (zero-based). The caller
list pins direct calls in the listed parents. Indirect users are open.

A 32-byte key and a unit key paired with nine words provide one layout
witness. The comparison leaves actual field names and semantics open.
The 16-unit ThinLTO experiment produced 276 bytes, including a separate
sentinel load for the second field. Compiling the standalone probe with
one unit produces the two matching negation tests. These conditions
reproduce the body without identifying the original build configuration.

Run `python3 research/work-items/RE-001-i3929-pair104-second72/verify.py`
from the indexed repository root with Capstone and rustc 1.95.0 for the
Linux x86-64 target. The sized allocator shim follows RE-001-i3929-slab-row272.
No external crates, linking or node execution are needed. The archive
contains unlinked compiler output. Replay tests 14 placements, 532 mutations,
482/532 raw bytes and 476/476 fixed bytes.
