# RE-004 #3913 fees | Tag-four middle batch lookup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 45b51d092b525c7a127fa2bd095ee5a5afe8ff0d. Static observations and independent Rust semantics.

## Evidence

Change types: non-ui

Proof of change: The gate formerly required a preselected middle slice. VolumeBatches::middle in src/node115-fees/src/vlm.rs now resolves that input from the 56-byte rows. tests/middle.rs passes the result to check_tag_four_volume_gate. In ELF VAs 0x560f185..0x560f1fd the caller passes state +0x3c58 and a copied 20-byte leading address to 0x4716880, stores RAX at descriptor +8 and calls 0x5ab7f60 with seed zero. The leading call at 0x5ab7fb3 precedes forwarding the lookup result and leading sum at 0x5ab8064.

The 205-byte lookup FDE returns null on empty, singleton mismatch or failed probe. Singleton compares +32..52. Multiple rows call 0x4717440 and 0x3ee6c20. See sibling control-probes for the latter. At 0x543e111 and 0x543e123 null and zero count both lead to 0x543e57f returning RSI. Otherwise +8 supplies storage and +16 supplies count. Each 64-byte element contributes the key at +24..44. See segmented-fold for full downstream bodies and RE-004-node115-fee-solvency-and-vlm-gates/tag-four-thresholds for the signed gate.

Runtime logs: offline.log includes FDE checks, caller excerpts, complete lookup bytes, tools and traces. tests.log contains offline suite outcomes. From repository root run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/middle-batch-lookup/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: 24 Rust and five Python tests passed. 96/96 traces match a static model using decoded row and batch loads. Each line records mode, count, hash calls, storage reads, ordered base-100 key IDs and rejection code. Synthetic controls start at bucket zero. Empty, 20 singleton mutations, singleton hit and two collision outcomes cross lengths 0..3. Leading 7 plus 3 and 5 reaches floor 15 exactly. Inverted zero-count branch rejected. Truncated backing panics as a Rust fixture guard.

## Limits

Assumes valid storage behind resolved tokens, supplied hash and per-user totals, signed inputs 0 and signed floor 1 for these fixtures. Account relationships are inferred. No captured execution, ABI, allocation, unwind, compiled comparison, masks, two-build identity, registration or gate claim. Next resolve the table-specific hash input path at 0x4717440.
