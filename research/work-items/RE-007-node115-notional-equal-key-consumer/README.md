# Equal keys in the notional row consumer

Partial HL115-049, RE-007. Linux x86-64 release 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. [Collector](../RE-007-node115-notional-collector/README.md), [#7928](https://github.com/lalalune/hyperliquid-source/pull/7928) and [#7929](https://github.com/lalalune/hyperliquid-source/pull/7929) established the 32-byte output, caller, small sort and selected large-sort comparisons. Their open question was what happens to rows with matching keys after the sort. The separate 20-byte adjacent-run compactor in this repository uses another routine.

## Row arithmetic at 0x3cc5d00

Both sorting branches join at 0x3cc5d8c. The first adjacent pair has `rax = base + 88`. Its keys are at `rax-88` and `rax-56`, each eight bytes. For an equality at 0x3cc5da5 the exchanges at 0x3cc5dc3..ddf move 16+8 bytes between the two payloads. The earlier key's slot now contains the later payload. This starts the compacted prefix with one fewer logical row.

Afterwards RCX counts retained rows. At 0x3cc5e0c..e20, the source key at `rax-24` is compared to the previous retained key at `base + 32*RCX - 32`. An equality exchanges the entire 24-byte payload with the previous retained payload and advances the read pointer only. An inequality copies the whole 32-byte next row into `base + 32*RCX`, then advances both read pointer and retained count. Consequently the surviving payload is the last in each run in **post-sort order**. Only that retained prefix goes to the next representation. Zero and one bypass the scan. 0x3cc5e4c..e90 compares the surviving count with 64 inclusive for the flat return; 65 or more supplies the prefix end address to 0x3892060. A batch with 65 equal keys takes the one-row flat route.

At 0x4474a92..aa2 the upstream collector and this consumer share the same output descriptor. On inputs of 2..20 rows, 0x436d299..29d and 0x436d2e1..2e9 move past preceding rows only on strict unsigned decrease; equal keys keep input order. The integrated small-report handoff therefore keeps the last input payload per full u64 key. For 21+ this packet accepts the resulting sort order as an input. It establishes neither the origin order of large-path ties nor the downstream tree's allocation/storage contract. A stopped collector stays at its original diagnostic boundary.

## Reproduce offline

From the repository root with Rust 1.95, Python 3.12 and Capstone 5.0.7:

```sh
python3.12 research/work-items/RE-007-node115-notional-equal-key-consumer/verify.py
python3.12 research/work-items/RE-007-node115-notional-equal-key-consumer/compare.py
cargo test --locked --offline --manifest-path src/node115-notional-collector/Cargo.toml
```

The comparison uses SQLite's window ranking to select all three payload words by source position, treating full-width unsigned keys as big-endian blobs. Small inputs enumerate permutations with duplicate runs, high-bit keys and distinct payloads. Post-sort cases distinguish the 64/65 surviving row boundary from total input length. The Rust integration starts from two actual source-format position spans. All execution is independently built source.
