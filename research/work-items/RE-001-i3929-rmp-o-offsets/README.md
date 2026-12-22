# Which parent offsets feed the MessagePack o writers?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Parent plus call offset | Load from r15 | write_uint | Growth |
| --- | --- | --- | --- | --- |
| 0x260e390 | 0x25dbb90 +1089 | 240 | 0x25e9f10 | 0x231e050 |
| 0x2ce87b0 | 0x2bbe3a0 +870 | 16 | 0x25e9f10 | 0x231e050 |
| 0x37bcc50 | 0x369e0d0 +870 | 16 | 0x3d51450 | 0x43bd910 |
| 0x44f69e0 | 0x4499aa0 +918 | 240 | 0x3d51450 | 0x43bd910 |
| 0x520cc50 | 0x5194630 +1025 | 240 | 0x57cfd20 | 0x5963a10 |
| 0x5aafa90 | 0x5a09530 +870 | 16 | 0x57cfd20 | 0x5963a10 |

Offsets are decimal. Each parent passes its word in rdx and the
serializer in rsi. The flag at +27 gates writes of a1 6f, the
one-byte key o. The value reaches write_uint at +74 either way.
The [linked integer census](../RE-002-node115-rmp-encode-link/linked-comparison.json)
identifies the helpers. Only the six 224-byte entries receive credit.

The [probe](probe.rs) consumes the single-field compound by value.
Borrowing it in the initial build gave 218 bytes and extra buffer
reloads. The fixed bytes alone accept a sibling from another group.
Decoding that sibling's relative operands at the candidate address
fails the edge test in every case. Neither a domain meaning for o
nor an exact crate version follows from this match. Next compare
the adjacent fields of both parent layouts.

Run python3 research/work-items/RE-001-i3929-rmp-o-offsets/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 450. [Records](records.json)
show 1278/1344 raw, 1272/1272 fixed, 18 placements and 1344 mutations.
No captured code runs.
