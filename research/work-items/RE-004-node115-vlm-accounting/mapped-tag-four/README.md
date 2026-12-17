# RE-004 #3913 fees | Seeded batch selection through the tag-four decision

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 067148a0d0c5a487dc8ea1370119d342212fddd5. Static analysis and independent Rust.

## Evidence

Change types: non-ui

Proof of change: The previous gate needed preselected batch records and an external totals resolver. In src/node115-fees/src/solvency.rs TagFourTables::check accepts resolved map storage, signed operands, floors and a backing pointer resolver. src/vlm/table_fold.rs and src/vlm.rs share the seeded lookup across 56/112/152-byte rows without decoding volume lanes from the batch descriptor. Both gate interfaces now share the signed and rejection logic.

Within the ELF VA FDE [0x560eb10,0x560f890), 0x560f185 uses R12+0x3c58 and 0x560f1f5 passes R12 to the segmented fold with zero seed. The batch lookup [0x4716880,0x471694d) reads +56/+64 for hash 0x4717440 and passes header +24 to 0x3ee6c20. Its +8 mask therefore sits at header +32. The probe loads the reverse index at control base minus 8 times (slot+1), checks the row count and compares +32 and +48. The caller reloads the candidate index at -8 and repeats the bound check before multiplying by 56. Selection precedes the leading user call at 0x5ab7fb3. Only the subsequent middle call at 0x5ab8064 reads count and storage.

Runtime logs: offline.log includes full probe bytes, focused caller instructions, hash vectors and matched examples. The replay checks sibling logs including tool versions, complete FDEs, defaults, table hashing and signed conversion constants. Reproduce at repository root with Python assertions enabled.

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/mapped-tag-four/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records 32 Rust and five Python passes. tests/mapped_gate.rs checks 840/840 traces against the static model, including 208 exact rejection payloads. Synthetic controls force a fingerprint collision. The leading and repeated zero key each contribute 7+4 and one raw carry (v). The middle key with final byte 1 misses. Storage reads (r) follow the first carry and precede subsequent carries. Signed overflow (s) occurs last, even above the volume floor. Empty tables, singleton misses, collision misses and zero lengths avoid storage. Duplicate high seed, candidate at length and truncated storage are rejected.

## Limits

Valid resolved storage and returning overflow diagnostics assumed. Corrupt fixtures panic as Rust guards. Signed base is supplied on the nonnegative path. No captured execution, native allocation or logger, full action, compiled comparison, masks, registration or gate claim. Next trace the intervening signed input and threshold loads back to state.
