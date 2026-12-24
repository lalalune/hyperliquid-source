# Which two inner values skip the tag-three child?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The full tag selects the child path only for three.
A signed less-than against the minimum signed word plus
two returns for exactly the two lowest signed words.
The threshold itself falls through. Both entries pass
the address at +8, but their child jump targets differ.

The early return in the Rust model preserves the observed
comparison immediate and jl opcode. The equivalent positive
form produced a different immediate and jle in a local
control build. Both bytes are included in the comparison.

The other path releases +32 only for positive +24. Its
next gates check the low tag against two, the full tag
against zero and the size at +16. The model assumes valid
allocation pairs and treats both children as opaque.

Run python3 research/work-items/RE-001-i3929-signed-pair-child-gate/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM common-destination branch folding threshold is set to zero to retain the separate tag and length exits. This is a local compiler setting, not a claim about the node build.
[Records](records.json) show 220/242 raw, 218/218 fixed, 6 placements
and 242 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
