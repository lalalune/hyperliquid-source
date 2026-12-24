# When does the landing path receive the whole field?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The calls at 0x2ad7140 +22970 and 0x5a64aa0 +6308 reach
0x2aa6a40 and 0x5a45a90. A leading byte other than 68
forwards the base to a distinct fallback in each body.

For 68 the first helper receives the word at +8. Its
landing path passes +16 to 0x2abaac0 or 0x5a50e20.
If the first helper returns normally the handle at +48
decrements next. Unwinding from its slow call now
requires only buffer cleanup using capacity at +16.
The [probe](probe.rs) disarms the whole-field guard
after the first call. Next compare the fallback types.

Run python3 research/work-items/RE-001-i3929-byte-sixty-eight-landing/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 249/306 raw, 234/234 fixed, 18 placements
and 306 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
