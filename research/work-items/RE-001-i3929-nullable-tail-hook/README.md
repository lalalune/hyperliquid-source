# Which callback still runs after map cleanup fails?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x2502f40 calls 0x24ab580 at +1146 and +1192.
A leading byte vector uses its unscaled capacity. Offset
24 selects either a 16-byte ring release or the helper
0x2476790. Both exits then read the pointer at offset 88.

If present, that pointer supplies a dispatch table. Normal
cleanup jumps through slot zero at +87. The landing path
calls through the same slot at +112 before resuming unwind.
Both indirect instructions remain fixed in the comparison.

The [probe](probe.rs) models the callback with a nullable
handle. Intervening storage and table contents are opaque.
Next locate the initializer to resolve the runtime target.

Run python3 research/work-items/RE-001-i3929-nullable-tail-hook/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 108/128 raw, 108/108 fixed, 5 placements
and 128 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
