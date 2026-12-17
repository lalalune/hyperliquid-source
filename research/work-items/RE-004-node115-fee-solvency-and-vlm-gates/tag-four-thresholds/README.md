# RE-004 #3913 fees | Where does the segmented volume enter the tag-four gate?

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base ae77d8c58ffd4e29130113e343e548e780e39371. Independent behavioral Rust in src/node115-fees/src/solvency.rs with tests/tag_four.rs.

## Evidence

Change types: non-ui

Proof of change: Previously the segmented fold returned an unconsumed sum. ELF VAs in offline.log show the tag 4 path at 0x560f16a building a leading key from RBP and a middle batch from 0x4716880, tags 1/1, null outer ranges and zero seed. Call 0x560f1f8 reaches 0x5ab7f60. RBX saves its return, spilled at 0x560f254. On the nonnegative 0x560f241 path the stack +0x130 operand adds R14, reporting signed overflow through 0x64e4ea8 and saturating at 0x560f832 before either comparison.

At 0x560f4b4 the volume reload compares unsigned against the saved +0x790 threshold. JAE continues. Signed RBX >= +0x798 also continues via JGE. Otherwise 0x560f4fa writes 0x187 with the two thresholds at +8/+16 divided by 100 and 1000000 respectively. Ok represents continuation only. Threshold names are inferred. No action identity asserted.

Runtime logs: offline.log contains FDE identity, two bounded disassemblies with raw bytes, RIP data and synthetic Rust traces. tests.log covers the locked crate and focused Python checks. From repository root with assertions enabled run

```sh
python3 research/work-items/RE-004-node115-fee-solvency-and-vlm-gates/tag-four-thresholds/replay.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q
python3 -m unittest tests.test_fees_closure_115 tests.test_fees_vlm_accounting_115
```

Test results: 120/120 comparisons, 36 rejection payloads and 84 continuations. The static oracle reconstructs unsigned conversion from interleaved exponent words and subtracts both biases. It tests signed comparison flags and exact binary64 output bits. Fixtures include equality, negative thresholds, u64 maximum, mantissa rounding, and signed carry even on a volume pass. Inverted jump opcodes and swapped scale lanes are distinguishable.

## Limits

Only Rust tests executed. Assumes valid resolved batch storage and externally supplied base (nonnegative) and adjustment. Upstream signed aggregation, negative helper path, hash lookup, initialization, diagnostics internals and subsequent checks remain open. No Rust machine-code comparison, masks, two-build proof, registration or gate request. Next trace middle-batch lookup 0x4716880 and distinguish missing and empty accounts.
