# Why did the order reader cleanup probes differ at +33 and +34?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

[Order readers](../RE-006-order-readers-19c5200/README.md) and
[trigger](../RE-006-trigger-18f6010/README.md) recorded pointer loads
where the binary adds an offset. At 0x300c620, 0x300c6b0, 0x300da10
and 0x3011310 the two low table entries land at +32. The new probe
passes the inline field by address. Both builds and target encode
48 83 c7 10 there, adding sixteen to RDI before the 0x3025e80 tail.

On the other path, 0x300c620 reads capacities at +80 and +120.
The other three use +48 and +88. Allocation scales are eight and
32 respectively. Each function has two checked callers with three
stack arguments each. The replay checks 28 signed table entries.
Only four complete FDEs count, 451/527 raw and 447/447 outside
20 fields. Static only. The original types, reader behavior and
transitive behavior remain open. The existing node115-rmp-error-30273d0
window is excluded.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-order-drops/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_order_drops_115
