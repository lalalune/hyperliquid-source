# Which fields remain after each call unwinds?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Three direct calls enter 0x2a9fba0. The first helper
receives the word at +800. Next 0x2a93270 receives the
address at +808, the handle at +48 releases one count,
and 0x2abca20 takes +64. The last-count slot resolves
to 0x5a8eef0.

The landing sequence begins at +83 for the far field,
+95 for the handle or +115 for the final field. These
are instruction offsets. The [probe](probe.rs) registers
three scoped guards in reverse order. They retain a
pointer to the live owner, with each guard responsible
for a distinct manually held field. The final extent
is unknown. Next trace initialization of the far pair.

Run python3 research/work-items/RE-001-i3929-reverse-field-guards/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 108/141 raw, 105/105 fixed, 9 placements
and 141 mutations. No captured code runs.

Registry note (2026-12-23). RE-001-foundation-join-capture-2a9fba0 registered
0x2a9fba0 first, so merge dab08cf705 dropped this packet's window.
verify.py still compares and records every function above. Where another packet
registers one, it requires that window to have the same extent and to match #115
outside its relocations, and adds no second window.
This packet registers none.
