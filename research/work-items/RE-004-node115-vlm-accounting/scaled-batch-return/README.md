# RE-004 #3913 fees | Which volume does the batch fold return?

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `7b1575460db65981f2b7b7b0c2d31c869e8ca31c`. This corrects the parent packet's raw accumulator attribution.

## Evidence

Change types: non-ui

Proof of change: ELF VAs in target.log. In 0x543dc50 the +0x50 perp sum reaches R13 (0x543ddae), then RBX adds spot +0x40 (0x543dfc4). Carry reaches Location 0x6492e68, relocated to scaled_vlm.rs:16. Spot +0x48 is checked against complemented +0x58 headroom and can report raw_vlm.rs:17 through 0x6483fe0. Both paths add the saved RSI seed to RBX in RAX (0x543dfe1 or 0x543e096). Carry saturates at 0x543e0aa. Empty input returns RSI. The sibling 0x56195a0 uses the same lanes and 0x5ab81d1 passes its result into the batch via RSI on the indicated branch. Report GOT slot 0x64e4ea8 resolves to 0x4524e40. The names are inferred from these diagnostics.

Test results: before.log shows 95 versus 19 for seed 7 and spot (scaled 12, raw 88). To reproduce on the base use tests/scaled_batch.rs from this change under src/node115-fees with fold_users_scaled_volume renamed to fold_users_raw_volume and the seed constructors changed to RawVlm. Run the Cargo command below with --test scaled_batch. The updated public function takes and returns ScaledVlm. Eight cases cover isolated lanes, repeated saturation, empty input and carries including both lanes. No other repository callers of the retired name outside this crate were found.

Runtime logs: offline only. From repository root with locked path dependencies and tool versions in target.log run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/scaled-batch-return/replay.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q
python3 -m unittest tests.test_fees_vlm_accounting_115
```

## Limits

target.log checks three FDE ranges via signed PC-relative .eh_frame fields, shows all instructions and tests exact byte pins with one-bit mutations. after.log records Rust and packet checks. No normalization or compiled identity claim. The Rust model consumes resolved rows and assumes returning overflow reports. Map lookup, initialization, unwind behavior and native ABI remain outside scope. No gate or registry request. Next trace the two volume gates consuming 0x2a8ae60.
