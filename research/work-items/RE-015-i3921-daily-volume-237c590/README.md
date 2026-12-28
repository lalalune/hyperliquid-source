# RE-015 #3921 · userFees daily volume collector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The open 460-byte candidate in RE-004-i3913-fees-open-bodies is preserved.
The new Rust collector covers the complete 340-byte FDE at
`0x237c590..0x237c6e4`. Run from the repository root with rustc 1.95.0.

```sh
bash research/work-items/RE-015-i3921-daily-volume-237c590/check.sh artifacts/node/115/hl-node
```

At 0x297b02f the reader constructs 0..=14, then passes the date, exchange and
user references and range to the collector at 0x297b07b. The reversed range
yields oldest first. The collection helper takes the mapped iterator by value.
Retaining its function pointer preserves the aggregate return ABI. The harness
uses the existing allocator interface for compilation only. Tests run with the
standard allocator. No captured code is executed.

The raw object matches 318/340 positions. All 316 positions outside ELF
relocations agree. The Rust test checks all six emitted RELA entries using
S + A - P in a separate comparison buffer. The two fold calls resolve to
0x2c81080 (RE-012-i11361-user-fees-state). The malloc, handle_error and
sdallocx GOT slots and unwind PLT entry are established independently in
RE-006-i3915-orderbook-filter-collect-237b930. The result matches 340/340
positions. The unmodified object is not raw-equal. No registry credit claimed.

The row calculation uses projected day numbers and preselected markets.
Tests compare all three lanes in 150 rows from the ten interpreted replies,
and cover range boundaries, saturation and doubled spot volume. The native
calendar encoding, full exchange layout, row closure bytes, unwind metadata
and whole-node link remain outside this comparison.
