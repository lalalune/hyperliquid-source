# RE-004 #3913 fees | Per-table storage through seeded volume return

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Source base f33387a16093fab9e1784f01ec89d0d1ba8f3bfb. Static observations and inferred volume map layouts.

## Evidence

Change types: non-ui

Proof of change: The earlier seeded fold required a caller-supplied index. src/node115-fees/src/vlm/table_fold.rs now takes resolved row and raw index storage. It selects the logical prefix from header +16, bypasses storage at lengths zero and one, hashes the user with each map's seeds and consults the shared probe in vlm.rs. Physical bucket indices are decoded directly in reverse order without copying.

In ELF VA [0x561dba0,0x561de37) state +0x7c8 and +0x7d0 supply DEX storage and length. Perp headers start at record +0x60 with stride 0x510. Spot uses state +0x3f0. Calls 0x561dc1c and 0x561dd33 reach 0x4716be0 and 0x4716cc0. Both pass header +24 to the probe after hashing at 0x4717440 (see table-hash). The control pointer and mask are at +24 and +32. Each probe subtracts eight times the masked slot then loads at -8. Widths 152 and 112 select lane offsets 80/88 and 64/72 respectively. Scaled and raw additions saturate independently before adding the initial scaled seed. See indexed-user-rows for initialized default selection.

Runtime logs: offline.log preserves the five complete FDEs, tools and traces. Run from repository root

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/seeded-table-fold/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records 27 Rust and five Python passes. The static model uses decoded probe scale, displacement, strides and lane loads with table-hash cases 0, 63 and 66 replayed. Each of two perp maps and one spot map independently selects empty, singleton miss/hit or multi-row miss/hit. Lane zero collides and lane 15 wraps into the mirrored tail for spot. Two seeds cross the final overflow boundary. All 250 scaled returns and report counts matched. Changing the negative displacement to zero failed candidate bounds. Rust also rejects index two at length two despite three backed rows.

## Limits

Resolved pointers, synthetic storage, valid mirrored controls and supplied initialized defaults assumed. No captured execution, allocation, panic ABI, logging payload, two-build or compiled comparison, masks, registration or gate claim. Next determine the initialized fallback lanes behind 0x64fda80 and 0x64fd958.
