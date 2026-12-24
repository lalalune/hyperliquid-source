# Which layer releases the allocation around 96-byte entries?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Calls checked | Rebuilt function | Tree step | Unwind item |
| --- | --- | --- | --- | --- |
| 0x2326c10 | 3 | Vec of Large, Drop::drop | 0x2448aa0 | 0x2300c50 |
| 0x5945290 | 3 | Small slice drop glue | 0x51dda90 | 0x59593b0 |
| 0x22fcb30 | 1 | Vec of Small drop glue | 0x2448aa0 | 0x2313be0 |

The first two bodies both span 327 bytes. Swapping their
compiler bodies fails comparison. The first reads a vector
header and walks 248-byte rows at field offset 24. The second
takes a slice and walks 224-byte rows at offset zero. Each
normal tree call at +246 agrees with the call at +150 in
its own landing helper. Each helper scales capacity by 32
then triples it. The last entry walks the shorter rows but
shares the first step. It also scales outer capacity by 224
at +293 and +390 for normal and unwind release.

The [probe](probe.rs) uses a cold manually held tree arm with
external iterator and allocator interfaces. Padding models
unknown data. The type names describe layout only. Next trace
the construction sites to distinguish the two tree specializations.

Run python3 research/work-items/RE-001-i3929-ring96-owner-layers/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two.
[Records](records.json) show 1015/1076 raw, 1008/1008 fixed, 17 placements,
seven calls and 1076 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-7): verify.py now tags the windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4); the other windows stay rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
