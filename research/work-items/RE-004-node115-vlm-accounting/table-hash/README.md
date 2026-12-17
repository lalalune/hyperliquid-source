# RE-004 #3913 fees | Table-specific address hashing

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 20af3c5206d0590646bb97d431b062a9c0dab7e9. Static observations and independent Rust reconstruction.

## Evidence

Change types: non-ui

Proof of change: Multi-row probes previously required an external hash. VolumeHash in src/node115-fees/src/vlm/table_hash.rs derives it from a 72-byte header prefix and user. ELF VA calls at 0x47168ec, 0x4716c52 and 0x4716d2c use +56 and +64 as RDI and RSI and the original user as RDX. The return feeds the batch, perp and spot probes respectively. See control-probes for bucket semantics and RE-002-node115-indexmap-key-link for prior library attribution.

The complete [0x4717440,0x47175ab) FDE initializes four words and a zero tail, then calls [0x45927a0,0x4592977) once with length 20. The empty-tail branch processes two little-endian words and a four-byte remainder. Finalization folds length into the high byte, compresses once and applies three rounds after XOR 255. SipHash-1-3 is inferred from constants, rotates and round counts. All adds wrap at 64 bits.

Runtime logs: offline.log contains tool versions, full FDEs with bytes and 290 comparisons. From repository root run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/table-hash/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records 25 Rust and five Python passes. The static oracle reduces decoded register arithmetic with manually mapped transfers and fixed-length branches. Cases 0..287 set each bit of the two seeds then address in little-endian order. Cases 288 and 289 are zero and all ones. All matched. Zero-seed cases also check Rust DefaultHasher. Changing 255 to 254 invalidated the all-ones result.

## Limits

No captured execution, general streaming helper, seed generation, source identity, two-build or compiled match, masks, registration or gate claim. Next integrate distinct table hashes into the seeded fold.
