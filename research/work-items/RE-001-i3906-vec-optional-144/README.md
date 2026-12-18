# Which optional vector starts after a three-word prefix?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

All ten calls pass RSP+32. At 0x50eea40 and 0x50f23b0 the capacity
is the first word. At 0x50eef30 it is at +24. A NEG overflow check
skips the entire release for the absent variant. The four callers
of the first body also call the third. The middle body has two
calls in one other caller.

The loop walks 144-byte rows and loads the inner pointer at +40.
A shift by four and a ninefold LEA recover the same outer size.
The prefix is opaque. The two builds differ only in its length.

Replay checks the caller arguments and both allocator references.
Only 3 complete FDEs count, 348/372 raw and 348/348 outside
6 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-optional-144/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_optional_144_115
