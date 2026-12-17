# RE-004 #3913 fees | Resolve the spot quotient for volume gating

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d6d0857db524304d6ed3b0c94688fdfb6b67ddc4. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: spot-base previously supplied a converted quantity. src/node115-fees/src/spot.rs now builds SpotQuote from the returned price, amount and resolved token records. The existing spot-base replay verifies both call slots. ELF VA 0x3bf4e3e skips zero before metadata. At 0x3bf4e47 the amount, asset and price enter RDI, RSI and RDX. ECX is cleared and R8 points to spot +16. The 369-byte FDE at 0x434f790 indexes that context's +32 array with stride 344 and subtracts byte 72 from 73. Borrow or power overflow reaches 0x434f8e7. Zero through 19 fit. The extra factor 100 multiplies in 128 bits. RELA at file 0x135c48 resolves the division to 0x63efec0. A clear BL bypasses remainder adjustment. The high quotient must vanish and low must be strictly below 0x28f5c28f5c28f5c. A clear AL gives Converted(None), retaining the later name check.

Runtime logs: offline.log includes raw FDE bytes, versions, source hashes and individual Rust and interpreted results. tests.log records 48 Rust and five Python passes. Run at repository root with assertions enabled and the existing exchange-token-decimal-scaling-115 static Python evaluator.

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/spot-valuation/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: 1200/1200 matched including 225 refusals. Inclusive bound disagreed ten times and setting CL disagreed 776 times. Four invalid decimal pairs panic even with zero amount. Rust checks out-of-range metadata and missing price separately.

No captured execution, native panic equivalence, compiled byte comparison, masks, registration or gate claim. Next resolve direct and two-leg price selection at 0x3bf61d0.
