# RE-010 · Node #115 Trading & State `serde_json` Decoders (Band 1 + Band 2)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Clean-room offline Rust 1.95.0 ThinLTO reconstruction of `serde_json` (`1.0.154`, `raw_value` + `unbounded_depth`), `hashbrown` (`0.15.2`, `allocator-api2` + `inline-more`), `indexmap` (`2.7.1`), `tikv-jemallocator` (`0.6.0`), and clean-room L1 trading/exchange/orderbook/staking/bridge state struct decoders across both Band 1 (by-ref `io::Error` drop) and Band 2 (`--features alt_trading_json_decode/second`, by-value `io::Error` drop). Zero `crates.io` registry dependencies; all crates vendored in-repo and locked offline.

## Summary

- **Total matched windows:** `834` complete `#115` `.eh_frame` FDEs (`0` extent mismatches, `0` non-relocation byte diffs)
- **Total `.text` bytes:** `841,909 B` (`761,765 B` raw-equal, `90.48%`)
- **Negative controls:** `834/834` single-bit non-relocation flip controls rejected by `census.py --verify`; operand check validates every jump table, constant literal, relocated vtable/data reference, and FDE call target.
- **Dedicated shard:** `research/byte-windows/alt-trading-state-json-decoders.json`

| Component | Attribution | Windows | Bytes | Raw-equal |
| --- | --- | ---: | ---: | ---: |
| `assets` | `first-party` | 2 | 364 | 318 |
| `foundation` | `first-party` | 107 | 58,925 | 54,472 |
| `foundation` | `rust-alloc` | 2 | 520 | 463 |
| `foundation` | `rust-core` | 194 | 43,400 | 37,717 |
| `foundation` | `vendored-crates` | 529 | 738,700 | 668,795 |
