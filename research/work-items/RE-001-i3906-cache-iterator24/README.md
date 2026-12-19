# Cache deque iterator cleanup at 0x5b14990

RE-001 / #3906, foundation, rust-core, Linux x86-64 node 115.
RE-001-node115-cache-deque-collect already compared this helper and
left it outside the collector registration. Here a separate build with
a local allocator shim checks the iterator against a second layout.

The collector at 0x5b99c80 passes r13 at 0x5b99ecf and calls this
cleanup at 0x5b99ed2. The two spans call 0x57d76b0 through +87 and
+98. If the first span unwinds, +167 reaches the same slice destructor.
Both buffer releases use slot 0x64df4a0 (+136 and +194). The remaining
fields lead to 0x63f0a50 and slot 0x64df4c0. The existing collector and
slice records are required and excluded here.

A word and two Arc pointers occupy 24 bytes. Replacing that word with
three keeps the same compiler section length but changes the scale in
the first span address (+78) and both allocation sizes (+117, +186).
This 40-byte control reproduces the registered 0x5b15d10 outside fields.
It establishes a stride distinction only. The Arc contents and the
sibling's application type remain unknown.

Only the complete 212-byte iterator FDE counts, 188 raw and 184/184
outside the seven fields. The replay checks all 212 mutations, including
changes within displacements. The build adapts the collector's cache.rs
and the local sized allocator from RE-001-i3906-nested-row32.

From the repository root with Rust 1.95.0, x86-64 Linux target,
Capstone and indexed inputs, run

    python3 research/work-items/RE-001-i3906-cache-iterator24/verify.py
    PYTHONPATH=tests python3 -m unittest test_cache_iterator24_115
