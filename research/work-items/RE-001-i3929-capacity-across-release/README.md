# Which size survives a failure of the last-count call?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a43e70 the first word serves both as selector input
and as the eventual allocation size. On the live buffer
path rbx retains it across the decrement of the count
reached through +32 and the call via 0x64e5be0. The
relative relocation points to 0x5a8b8e0.

Both the normal and exceptional paths test the saved
word and load the data pointer from +8 afterward. The
probe separates these reads with a guard. Ordinary
field destruction reloaded the size in the trial build.
The dynamic arm instead takes its size from a table.
The original buffer type remains open. Check its
construction before assigning text semantics.

Run python3 research/work-items/RE-001-i3929-capacity-across-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 232/247 raw, 227/227 fixed, 5 placements
and 247 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
