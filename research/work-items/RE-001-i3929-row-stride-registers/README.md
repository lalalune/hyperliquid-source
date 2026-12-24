# Can equal function lengths distinguish the row layouts?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Both 304-byte bodies release an initial buffer of 32-byte
elements. Each then walks handles in a second buffer.
At 0x277ff30 the loop advances by 40 and the handle is
32 bytes into each row. At 0x594e120 it advances by eight
and the handle occupies the row. Both loops use the same
slow slot and preserve their stride during unwinding.

The 40-byte model matches all 268 fixed bytes. The other
matches 257 of 268. Exchanging r14 and r15 in the decoded
compiler body operands (excluding saves and restores)
accounts for all eleven differences in
the cursor and exception paths. The comparison records
keep those bytes unmasked. Cross-checking the wrong row
width fails more positions. The extra row fields are
opaque. Inspect their writers to determine their types.

Run python3 research/work-items/RE-001-i3929-row-stride-registers/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 538/608 raw, 525/536 fixed, 18 placements
and 608 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
