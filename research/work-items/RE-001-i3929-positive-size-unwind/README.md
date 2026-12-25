# Does an empty first buffer skip the second release on unwind?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two calls reach 0x59587d0. State three at +737 retains
two buffer obligations even when the nested gates skip
the count release. The optional inner sequence uses
+320 as a selector and clears +721 on both exits.

On unwind a zero capacity at +88 takes a signed positive
test of +64. Its taken edge jumps directly to the second
release. With a nonempty first buffer the inverted test
instead returns to the earlier resume site for nonpositive
sizes. The model assumes a valid allocation when positive.
The branch does not identify any particular negative
sentinel. Inspect construction of the +64 field next.

Run python3 research/work-items/RE-001-i3929-positive-size-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 227/262 raw, 218/218 fixed, 11 placements
and 262 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
