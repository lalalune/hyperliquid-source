# When do two buffers need a third release site?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3000db0 the first capacity shifts left four and the LEA triples
it, giving 48 bytes per element. The second uses sixteen. The error
buffer uses bytes and needs its own release site.

At 0x301f060 the dword at +24 selects an error tag at +32. On the
ordinary path the optional second capacity is at +40. The error
buffer uses the same +40 capacity, and its nonzero path branches
back to +86 for the common release. This leaves two allocator sites.

Replay checks six stack arguments and fourteen signed table entries.
Only two complete FDEs count, 206/239 raw and 203/203 outside nine
fields. Static only. Original types and runtime use remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-release-joins/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_release_joins_115
