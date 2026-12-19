# Register three previously compared inclusive partition helpers

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [inclusive range packet](../RE-001-i11359-w11n9-inclusive-range)
and [history partition packet](../RE-001-i3906-foundation-rebuild-history-partition)
already demonstrated the three complete equalities. This registration
credits those results. The new check builds all six combinations of
row width and predicate and compares each against all three targets.

| Call | Target | Row bytes | Inclusive bytes | Strict bytes |
| --- | --- | ---: | ---: | ---: |
| 0x4dce3e3 | 0x57f2c40 | 24 | 228 | 226 |
| 0x4dce7fa | 0x57f2b50 | 32 | 234 | 250 |
| 0x4dce4ca | 0x57f35c0 | 64 | 234 | 250 |

Only the three diagonal inclusive comparisons match. Even though
the last two bodies have equal lengths, swapping their strides
breaks equality. Each corresponding caller checks the returned
position against the length at +24. In the first caller the endpoint
flag selects the inclusive helper or the strict specialization.
The strict control reproduces the already registered 0x57f2fb0.
It receives no additional coverage here.

Run from the repository root with Rust 1.95.0, the Linux x86-64
target, Capstone and the indexed node artifact.

    python3 research/work-items/RE-001-i3906-partition-registration/verify.py
    PYTHONPATH=tests python3 -m unittest test_partition_registration_115

The verifier extracts complete VecDeque partition_point symbols,
checks the absence of relocations, calls and RIP-relative data,
and verifies all internal branch landings. The three complete FDEs
match 696/696 raw bytes. All 696 single-byte mutations fail equality.
Only dependency code is registered. The row payloads remain opaque.
