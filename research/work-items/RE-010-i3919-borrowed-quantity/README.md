# Borrowed MessagePack order quantity field

RE-010 / #3919, exchange, vendored-crates, Linux x86-64 node 115.
RE-001-node115-order-status-nested-fields describes this helper.
RE-001-node115-exchange-item-writers registers its parent and owned
sibling. The new comparison covers only 0x526ff60..0x5270074.

At 0x518917e the parent passes totalSz from r14+24. At 0x51891ad
it passes avgPx from r14+32. The verifier checks the two pointers
into read-only data, key lengths, field addresses and direct calls.
The named flag comes from +11 in the borrowed serializer. The owned
version reads +27. This changes exactly byte +21 outside relocations
and makes that control match the registered 0x5271d10 instead.

All three string writes reach 0x57cf860. Both formatter references
resolve through 0x64e5bd8 to 0x44a61d0. The two releases use slot
0x64df4a0, followed on unwind by 0x63f0a50. The compiler probe
declares the formatter as an external Rust function. Its implementation
and all other callees are outside this claim. The quantities pass
through the formatter before MessagePack string encoding.

The probe adapts replies.rs from the exchange item packet and the
local allocator from RE-001-i3906-nested-row32. The offline path-only
Cargo build follows RE-009-i3923-one-byte-f64. It retains both sink
types without executing the probe. Repeated symbol identity is checked
before omitting temporary path-dependent Rust hash suffixes.

One 276-byte FDE, 247 raw and 244/244 outside eight fields. All 276
mutations checked. From repository root with Rust 1.95.0 and the
Linux x86-64 target, Python 3.11+, Capstone and indexed inputs, run

    python3 research/work-items/RE-010-i3919-borrowed-quantity/verify.py
    PYTHONPATH=tests python3 -m unittest test_borrowed_quantity_115
