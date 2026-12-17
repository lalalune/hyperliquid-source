# RE-004 #3913 fees | Select and compose spot prices before the volume gate

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bb84d3134ab691e1b5bf8f2530b6a31eac42f4d5. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: spot-valuation required a supplied asset price. src/node115-fees/src/spot_routes.rs now resolves that price from occupied map rows, pair lists and a reader for individual pairs. tests/spot_routes.rs connects this to SpotQuote::from_price and VolumeMap::spot_base. Names are inferred. See also RE-007-node115-spot-scalar-conversions for the composition arithmetic.

At ELF VA 0x3bf4e3b the spot-base call resolves to [0x3bf61d0,0x3bf6514). Zero returns zero. Two 24-byte maps at +88 and +160 chain keys at row +8 to values at +16. The third at +304 uses stride 120 and key +112. Equality of +48 to the first result returns zero at 0x3bf6387. Misses resume selection. This models valid unique rows, excluding hash probing, null backing and corrupted candidate indices. Multi-row calls at 0x3bf6232/42, 0x3bf62bf/cf and 0x3bf6347/57 remain open.

Metadata +88 and +96 supply pair indices. The first 32-byte pair with +8 zero wins. If absent only the first pair selects an intermediate, with one more scan and no recursion. RELA file offset 0x145200 resolves both the direct tail and the two reads to 0x3c11570. Intermediate price comes first, even if zero. The tail at 0x3bf64ab passes both prices and the original first pair to [0x3c201e0,0x3c20385). Decimal scale comes from the intermediate. Overflow at 0x3c2022c tries exact division left then right, otherwise divides the larger operand before multiplying. A second overflow gives zero.

Runtime logs: offline.log records raw instructions, tools, hashes and Rust versus interpreted traces. tests.log records 51 Rust and five Python passes. From repository root with Python assertions enabled run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/spot-routes/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: the previous valuation log reproduced. The repository Python evaluator interprets empty and singleton paths and composition with synthetic memory, intercepting the three pair reads and checking their context. The subsequent nonzero conversion is separately interpreted with amount 199. All 400 traces matched including 100 two-leg reads. Widening the product changed 38 results. Inverting JE at 0x3bf6387 in memory changed 100 traces. Rust checks early termination before invalid indices, bounds failures and scale failure after both reads.

No native target execution, compiled comparison, normalization, placement or gate claim. Next trace the pair reader at 0x3c11570 and identify when its context supplies zero.
