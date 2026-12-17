# RE-004 #3913 fees | Bind initialized records to the seeded user fold

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base c324f30f44201e7b4f41944f8d356c2606cddfea. Static successful paths only.

## Evidence

Change types: non-ui

Proof of change: The existing fold required two supplied defaults. In src/node115-fees/src/vlm/table_fold.rs fold_user_maps uses separate LazyLocks for perp and spot. vlm.rs keeps absence explicit until the post-lookup default selection. The configurable path remains available for differential controls.

At ELF VA [0x561dba0,0x561de37) each lookup precedes a guard test, even for a hit. Zero DEX count jumps over the perp guard. Nonzero guards enter 0x561dc73 or 0x561dd89 with record pointers captured on the stack. Calls at 0x561dca8 and 0x561ddc1 use relative relocation 0x64df9f0 to 0x5c87d50. Initial state 3 admits the uncontended compare-exchange at 0x5c87d93. RCX saved at RBP-80 supplies the vtable at 0x5c87e40. The call at 0x5c87e44 uses +32 and the subsequent exchange publishes the result.

| Guard | Vtable slot | Wrapper | Constructor slot | Constructor | Pair offset |
|---|---|---|---|---|---|
| 0x64fdaf8 | 0x648c4b8 | 0x44db370 | 0x64fda80 | 0x44e9f40 | 80 |
| 0x64fd9a8 | 0x6476b40 | 0x3c4c590 | 0x64fd958 | 0x3d25c00 | 64 |

Both wrappers call through RBX and copy 16 bytes from the stack result into the record at the indicated offset. The perp result starts at RSP+8. Both lane pairs decode as zero. Conditional moves at 0x561dc38 and 0x561dd4c choose these records on null. An initial spot candidate 0x3ced300 also copies the pair but is at +24. Both displaced slots fail replay.

Runtime logs: offline.log contains the dispatch and wrapper FDEs, actual relative targets and synthetic results. Replay imports the pinned constructor store decoder from initialized-records and checks seeded-table-fold output including fold bytes and 250 prior cases. From the repository root run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/lazy-volume-fold/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records component checks. All 1125 scaled returns and carry counts matched the static model across 125 table combinations, three DEX counts and three seeds. The all-hit case produces 1113 and two raw carries before seed addition. No normalization, compiled registration or gate requested. No captured execution. Resolved storage assumed. Poison, contention, panic and logger behavior remain open. Next bind segmented users to the shared maps and validate repeated lookups across batch boundaries.
