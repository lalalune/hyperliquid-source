# Why can the second word reach two different count helpers?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two calls reach 0x4f34aa0, three reach 0x57e44e0 and six
reach 0x5956b80. Each tests the first word before choosing
how to interpret the pointer at +8.

| Path | Count slot | Relative relocation |
| --- | --- | --- |
| Pair, first word | 0x64e4f98 | 0x5a8d7c0 |
| Pair, optional second word | 0x64e4fa0 | 0x5a8b3e0 |
| Single, second word | 0x64e4cb8 | 0x5a8e7c0 |

The zero branch at +13 skips to +65. Here the second
pointer is decremented without a null test. The pair path
instead checks that pointer at both normal and landing
sites. The latter reuses the optional second slot.

The [probe](probe.rs) uses a nullable representation for
the pair and a separate token type for each slow path.
The compile-time model leaves payload types and original
memory order open. Next identify which producer stores zero
in the first word.

Run python3 research/work-items/RE-001-i3929-optional-count-paths/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 384/444 raw, 372/372 fixed, 18 placements
and 444 mutations. No captured code runs.

All three windows belong to other packets that name the values: 0x4f34aa0
and 0x57e44e0 to [the optional rows drop](../RE-008-node115-frame-optional-rows-drop/),
0x5956b80 to [the broadcast receive packet](../RE-010-i3924-broadcast-recv/).
The check requires those windows to have the same extent and target
digest, and registers nothing itself.
