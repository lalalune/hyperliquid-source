# Which buffer survives a failing map drop?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3010d20 and 0x3018a50 a leading word shifts the ordinary
capacity from +48 to +56. The inner discriminant moves from +80 to
+88. One variant calls 0x392f260 and the other scales a list capacity
by 24. Both normal and unwind paths release the outer allocation
with a scale of 32. Only the latter resumes via 0x63f0a50.

The two exception tables at 0x29872c and 0x298d9c place landing
pads at +157 and +158 respectively. The model uses an explicit
drop guard to reproduce this order. The child is outside coverage.

Replay checks 12 stack calls and 14 signed table entries.
Only 2 complete FDEs count, 336/387 raw and 331/331 outside
14 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-map-guard/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_map_guard_115
