# When can the success and error buffers share a release?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3002810 tag 9 joins the byte buffer path at +40. At 0x300cae0
a dword tag selects the error decoder and the optional vector can
join its unscaled release. Each uses one allocator reference.

At 0x3001fa0 the capacity sentinels 2^63 and 2^63+1 distinguish
absence and error. At 0x3004750 only the ordinary capacity shifts
left by five. These bodies each have two allocator references.
The replay uses two codegen units for the plain layout and four
for the others. It verifies fifteen stack arguments and 28 signed
table entries. Only four complete FDEs count, 272/324 raw and
268/268 outside fourteen fields. Static only. Original Rust
types and the meaning of the extra words remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-capacity-tags/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_capacity_tags_115
