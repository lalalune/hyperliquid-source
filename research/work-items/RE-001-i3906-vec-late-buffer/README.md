# Where does the late buffer begin in a 232-byte row?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The direct calls at 0x51fe766 and 0x51fe81a pass stack addresses
+16 and +96 respectively. Their targets 0x51b2e30 and 0x51c53a0
both initialize R12 at row+152. The read eight bytes behind it
selects the inner capacity at +144. Only a nonzero capacity
reaches the call through R13.

The 232-byte pointer advance agrees with the IMUL used for final
outer release. The probe models the two surrounding regions as
eighteen and eight machine words. Their contents are unknown.

Replay checks the caller arguments and both allocator references.
Only 2 complete FDEs count, 236/252 raw and 236/236 outside
4 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-late-buffer/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_late_buffer_115
