# Where is the fifth capacity stored?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3010780 the ordinary path loads capacities at offsets 0, 32,
64, 88 and 144. Each pointer is eight bytes beyond its capacity.
The fifth load uses a four-byte displacement. A C-layout model
with a four-word gap after the fourth buffer accounts for that
load and the matching pointer at +152. The error buffer uses
a separate release at +16 relative to the input.

The six allocator references all resolve to slot 0x64df4a0.
The four call sites belong to 0x3300560. The intervening words
are opaque in the model.

Replay checks 4 stack calls and 7 signed table entries.
Only 1 complete FDE counts, 156/187 raw and 155/155 outside
8 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-five-buffers/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_five_buffers_115
