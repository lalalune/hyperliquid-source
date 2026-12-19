# Two MessagePack epoch_values writers using the local map

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Parent call | Child | Stride | Map writer | Control |
|---|---|---|---|---|
| 0x420b48e | 0x3be64e0 | 32 | 0x4159450 | 0x5aeade0 |
| 0x420b68f | 0x3be66e0 | 80 | 0x4172540 | 0x5aeb0f0 |

Run `python3 research/work-items/RE-008-i3928-epoch-local/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. In a temporary copy of the
[wave 9 harness](../RE-009-i3923-abci-rmp-serde-wave9/), switch the
round_to_val type to its local implementation. Build offline with
vendored serde 1.0.229, rmp 0.8.14, rmp-serde 1.3.0 and the
[tracker allocator](../RE-006-i3915-tracker-writers/probe.rs).

The controls use cmp 1 and jne before the second key. The local
model yields cmp 0 and je, fixing +180 and +181 in each body.
This reproduces the code shape without establishing crate identity.
Both parents load epoch_values and both children write initial_round
and round_to_val. The 32-byte path shifts by five. The 80-byte path
multiplies by five before shifting by four.

966/1018 raw, 954/954 fixed. Check all 16 placements including the
compiler literals. A bit flip at each byte changes the comparison or
a destination. Only the two child FDEs count.
