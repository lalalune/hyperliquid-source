# RE-004 #3913 fees | Multi-row volume index probes

Linux x86-64 #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 5a94ec4b809be9e4cffe3cd2087e2ed145437d50. Static observations and independently authored Rust.

## Evidence

Change types: non-ui

Proof of change: Previously the indexed fold needed an external bucket result. VolumeIndex::probe in src/node115-fees/src/vlm.rs now supplies that result from control bytes, logical reverse buckets, table rows and a resolved hash. ELF VA calls 0x4716c76, 0x4716d50 and 0x4716910 lead to full FDEs [0x3ee6740,0x3ee687c), [0x3ee69c0,0x3ee6aec) and [0x3ee6c20,0x3ee6d4c). See indexed-user-rows for the first two callers and RE-002-node115-indexmap-vector-reads-link for prior caller identity.

Control groups start at hash & mask. High seven bits select lanes via pcmpeqb. tzcnt and clearing the lowest bit visit candidates in ascending order. Bucket i is at control base minus 8*(i+1). Unsigned bounds precede the 16+4 key comparison at stride minus 24. Only after exhausting candidates does 0xff stop traversal. Otherwise add successive multiples of 16 and mask. The hit returns a bucket end pointer, modeled here by its preceding index.

Runtime logs: offline.log contains target bytes, FDE offsets, direct edges, tool versions and fixture results. tests.log records the suite. From repo root run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/control-probes/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: 22 Rust and five Python tests passed. tests/probe.rs matches 480/480 static mask walks across three layouts, 20 collision key positions and eight placements including misses. All three altered backedges rejected. Invalid candidate index panics. Exhaustion without an empty marker is a Rust guard for malformed storage, outside the target equivalence claim.

## Limits

Valid power-of-two tables with mirrored tail and representable offsets assumed. Synthetic fixtures only. Branch summaries use decoded operands, without executing captured code. Hashing, allocation, panic and unwind behavior remain open. No compiled comparison, masks, two-build identity, window registration or gate requested. Next connect the 56-byte lookup to tag four.
