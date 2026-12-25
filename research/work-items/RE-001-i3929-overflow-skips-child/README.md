# Which inner word bypasses the tag-three child?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

On tag three, zero minus the word at +8 overflows only
for the minimum signed word. That edge returns. The other
edge jumps to 0x2311260 with the field address, not its
contents. Neither edge takes the direct sized releases.

For other tags a positive signed +24 controls release of
+32. The subsequent compare uses the low 32 bits of the
saved tag against two, then tests the full word against
zero. Only a nonempty +16 can reach the final release of
+8. The model assumes valid allocations and leaves the
child opaque.

Run python3 research/work-items/RE-001-i3929-overflow-skips-child/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM common-destination branch folding threshold is set to zero to retain the separate tag and length exits. This is a local compiler setting, not a claim about the node build.
[Records](records.json) show 102/113 raw, 101/101 fixed, 3 placements
and 113 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
