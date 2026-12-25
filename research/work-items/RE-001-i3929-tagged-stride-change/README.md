# How can a single helper serve 168 and 200 byte elements?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call from 0x231d880 +351 enters 0x2300650 with a
pointer, length and capacity in consecutive words.
It passes each 168 byte element directly to 0x230af10.
At 0x22b6220 +574 the call instead reaches 0x2305a10.
Its 200 byte elements pass +32 for a zero word and +8
otherwise. Both landing loops preserve these choices.

The [probe](probe.rs) assumes valid raw vector parts and
uses a two-variant enum to reproduce the larger layout.
The capacity multipliers independently confirm both
strides. Next identify the three extra words in variant zero.

Run python3 research/work-items/RE-001-i3929-tagged-stride-change/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 349/389 raw, 341/341 fixed, 12 placements
and 389 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
