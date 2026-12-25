# Which of two adjacent maps runs during unwind?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Calls | Field offsets | Ring strides | First step | Second step | Landing helper |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2301c00 | 21 | 0,32 | 32,20 | 0x244be40 | 0x2447f90 | 0x22f98a0 |
| 0x594bc90 | 3 | 0,32 | 32,20 | 0x51e48d0 | 0x51dc470 | 0x59453e0 |
| 0x23119a0 | 20 | 8,40 | 16,40 | 0x2450bb0 | 0x244c5a0 | 0x22fcd10 |
| 0x5957790 | 5 | 8,40 | 16,40 | 0x51e0e30 | 0x51e3a10 | 0x5947420 |
| 0x2306190 | 4 | 48,80 | 96,96 | 0x2448aa0 | 0x2448aa0 | 0x22fdc10 |

The loads at +12 and +163 read successive 32-byte fields.
The tree calls are at +150 and +310. The helper called at +343
repeats the second stride at +21 and +25 and calls the second
step at +150. For the final row the two steps coincide, so the
argument offset matters. Swapping any of the three equal-length
compiler bodies fails the comparison.

The [probe](probe.rs) uses cold tree arms and an external step
with an explicit output buffer. It models layout and cleanup.
It leaves traversal, prefix fields and payload types open.
Next trace constructors for the equal-stride case.

Run python3 research/work-items/RE-001-i3929-adjacent-map-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two.
Default constant hoisting emitted a movabs and separate comparisons.
Disabling that pass restored the second neg and overflow branch.
[Records](records.json) show 1684/1810 raw, 1670/1670 fixed, 35 placements,
53 calls and 1810 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
