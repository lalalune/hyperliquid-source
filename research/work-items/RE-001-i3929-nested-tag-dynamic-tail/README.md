# When does the outer selector read a dispatch table?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The stack argument at the incoming call reaches 0x5a55700.
Let H be 2^63. Words up to H+4 select the direct tail
0x5a50710. H+5 returns immediately. H+6 selects the pair
at +8 and +16. The probe uses five inner unit variants
to account for the offset. Other invalid words have no
assigned source meaning.

The table entry at zero is optional. Its failure path
repeats the size test and alignment computation before
resuming via 0x63f0a50. Both release sites use 0x64df4a0.
This establishes the wrapper boundary. The inner helper
and concrete trait remain unidentified.

Run python3 research/work-items/RE-001-i3929-nested-tag-dynamic-tail/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 173/186 raw, 170/170 fixed, 4 placements
and 186 mutations. No captured code runs.

The window at 0x5a55700 belongs to
[the rayon StackJob drop packet](../RE-012-node115-node-runtime-stackjob-drop-wave27/),
which compiles the same body from rayon-core 1.12.1 and names the word:
H+5 is an empty JobResult and H+6 a panic payload. The check requires that
window to have the same extent and target digest, and registers nothing
itself.
