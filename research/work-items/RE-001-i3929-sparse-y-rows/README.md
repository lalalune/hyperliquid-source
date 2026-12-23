# Which fields survive in the sparse y records?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Parent | Map length | Array length | Unsigned writer |
| --- | --- | --- | --- | --- |
| 0x23cbca0 | 0x2bbe3a0 | 0x25e7540 | 0x25e7c10 | 0x25e9f10 |
| 0x537d8d0 | 0x5a09530 | 0x57cdfd0 | 0x57cee80 | 0x57cfd20 |

At +832 each parent stores the byte for y. At +849 it calls its row
writer. Each child counts the nonzero words at offsets 0, 8, 16
and 24 for the container length. In map mode the one-byte keys are
i, a, k, u in order. All four value calls use the same unsigned
integer writer within one copy. No business meaning is assigned
to these letters. Next trace the records that supply the parents.

The [probe](probe.rs) adapts the repository's MIT [fee harness](../RE-004-node115-fee-owned-vec-rmp-2/harness/src/main.rs)
to four unsigned words. Companion types retain separate integer
helpers. Only the two 863-byte functions receive credit. Comparing
the fee writer at 0x547aa70 detects four fixed differences at +183,
+277, +371 and +461 before considering the signed helper calls.

Run python3 research/work-items/RE-001-i3929-sparse-y-rows/verify.py
from the root with Rust 1.95.0 and the Linux x86-64 target. The
offline probe never runs the node. [Records](records.json) show
1,634/1,726 raw and 1,614/1,614 fixed bytes equal. The verifier
checks 28 placements and 1,726 mutations.
