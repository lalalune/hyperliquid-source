# Does zero capacity skip the second field?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at +3984 and +11487 in 0x36961e0 reach 0x36cd840.
The first word controls whether cleanup reaches the field at +32.

* 0x8000000000000001 branches to the epilogue at +227.
* Zero goes to +76 and reads the second field.
* A valid nonzero capacity scales by 24 before continuing.
* The overflow tag passes the payload at +8 to 0x392f260.
  If that call unwinds, the landing path advances by 32
  and calls 0x36d02e0. The helper repeats both the 32-byte
  entry stride and tree step 0x3905a40 from normal cleanup.

An Option probe checked emptiness before overflow. The
[probe](probe.rs) models the first tag explicitly and arms
a guard while the payload is being released. It assumes valid
storage for each active arm. The payload helper and tree step
remain external. Next identify writes of the two tag values.

Run python3 research/work-items/RE-001-i3929-pair-empty-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two,
with constant hoisting disabled.
[Records](records.json) show 240/264 raw, 236/236 fixed, seven placements
and 264 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
