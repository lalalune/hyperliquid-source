# RE-004 #3913 fees | DEX adjustments before the tag-four thresholds

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 097ad78876c6e1aa516db032218f8c142595bb16. MIT independent Rust.

## Evidence

Change types: non-ui

Proof of change: src/node115-fees/src/solvency.rs previously required a final signed adjustment. TagFourTables::check_with_dex now folds volume first, checks the unsigned spot result fits i64, consumes ordered DEX outputs and runs the existing threshold and rejection logic. A high volume cannot bypass a failed conversion. TagFourFailure represents exceptional exits separately from the action result.

ELF VA FDE [0x560eb10,0x560f890), excerpts in offline.log. The call at 0x560f238 through 0x64e7b60 resolves to 0x3bf4cb0. JS at 0x560f241 reaches 0x560f86b. Count +0x7d0 and storage +0x7c8 drive a 0x510 stride on both loop edges. The first signed output at stack +0x70 after 0x3beb980 is converted before multiplication by row +0x4e0. The finite guard sends infinities and NaNs to zero. Finite values clamp to ±2^63 and truncate with positive saturation. Exactly i64::MIN branches to 0x560f85e before the magnitude bound. The two signed clamps use the same number as credit::FILL_FEE_PRE_X100_CAP. No x100 scaling occurs here. JO at 0x560f3c6 saturates and reports for each overflowing row before continuing. The final checked sum precedes floor checks at +0x790 and +0x798.

Runtime logs: offline.log records the static bytes, RELA records, versions, source hashes and comparison. tests.log records 34 Rust and five Python passes. From repository root with Python assertions enabled run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/dex-adjustments/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: mapped-tag-four replay unchanged. All 150 conversion results and eight ordered sums with report counts matched the Python model built from decoded constants and branches. Decrementing the bound changed 31 results. tests/dex_gate.rs checks early termination, rejection and overflow on the base addition.

The spot call and DEX lookup, default initialization and valuation are resolved inputs. Diagnostics assumed returning. No captured execution, panic reconstruction, compiled comparison, masks, registration or gate requested. Next recover the unsigned spot accumulation and connect it to this conversion.
