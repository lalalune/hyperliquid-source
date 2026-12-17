# RE-004 #3913 fees | Spot base for the tag-four signed conversion

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 33e0c563a22a32095fa6ead1737c30dee6dac5d1. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: The dex-adjustments packet required a supplied unsigned base. VolumeMap<112>::spot_base in src/node115-fees/src/vlm/table_fold.rs now selects the leading user's balance collection and folds it into that input. tests/spot_base.rs connects this method to TagFourTables::check_with_dex using the same spot table as volume. src/vlm.rs exports SpotQuote for the two stages of valuation.

From ELF VA 0x560f20d the first argument is R12+0x80. The call through 0x64e7b60 reaches [0x3bf4cb0,0x3bf4f9f), FDE 0xe4f7b0. Adding 0x370 selects R12+0x3f0. The direct call at 0x3bf4ccb targets the same seeded lookup [0x4716cc0,0x4716d8d) as seeded-table-fold. The initialized default at 0x64fd958 has count zero (initialized-records).

NEG overflow selects the sentinel form. +8 nonzero provides a pointer, +16 a second iterator input and +24 the remaining count for pairs supplied by 0x37c4880. Otherwise the first four words describe capacity, address, head and count. The target subtracts capacity at most once and forms two spans of 32-byte rows with key and amount at +0 and +8. Rust checks resolved storage bounds. Valid descriptors assumed.

At 0x3bf4ec0 key zero shifts by two then uses a high multiply and another two-bit shift. For x below 2^62 and multiplier m, x times (25m − 2^66) is nonnegative and below 2^66. The excess over x/25 is therefore less than 1/25 and cannot change its floor. Combined with the first shift this gives unsigned division by 100.

A null result from 0x3bf61d0 skips metadata. A clear low bit from 0x434f790 zeros the value but still reaches metadata for keys above one. Key one and exact four-byte HYPE avoid the 10^16 cap. Metadata stride is 344 and the name pointer and length are at +56 and +64. Unsigned carry reports and saturates, then iteration resumes. The caller checks signed range after the entire fold.

Runtime logs: offline.log contains raw bytes, FDE checks, source hashes, tool versions and comparisons. tests.log records 37 Rust and five Python passes. From repository root with Python assertions enabled run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/spot-base/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: dex-adjustments replay matched. All 1,008 synthetic physical ring traces matched totals, carry counts and callback order against decoded arithmetic and split spans. Corrupting the token changed 126 comparisons. Truncated ring storage panics. Five caller cases cover ordered inputs, misses, both thresholds and an unsigned carry that prevents DEX reads.

No captured execution, compiled comparison, masks, registration or full gate requested. Ordered iteration, native metadata access, valuation and diagnostics remain externally resolved. Next trace the nonzero key availability predicate in 0x3bf61d0.
