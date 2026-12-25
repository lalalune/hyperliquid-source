# RE-007-i3916-risk-relocations-wave2

- **Issue:** #3916 (`risk`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `185` registered `risk` windows (`53` template families + `120` symbol/ELF singletons; `353,200 B` total span)
- **Zero-Peeking Relocations Placed:** `1,438` (`0` mismatches; `5,273` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `elf_got_dyn`: `123`, `elf_plt`: `108`, `non_s5_sym`: `731`, `tmpl_got_glob_dat`: `23`, `tmpl_got_rel_runtime`: `400`, `tmpl_plt`: `53`
- **Raw-Equal Gain:** `328,235 B -> 333,871 B` (**`+5,636 B`**, `94.53%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`0` windows (`0 B`)**
- **Held-Out Disjoint Witnesses:** `142` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `10a7ad04a93dda4a94e68c4d82abdb9579067f372763eefa916863336efce353`

## Verification & Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3916-risk-relocations-wave2/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_risk_i3916_relocations_wave2_115.py
```

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-risk.json` | `71` |
| `dep-vendored-crates-06.json` | `18` |
| `byte-windows.json` | `13` |
| `fp-foundation.json` | `10` |
| `risk-clearinghouse-pretty.json` | `7` |
| `risk-state-codecs.json` | `7` |
| `re-002-node115-json-state-records.json` | `6` |
| `dep-rust-alloc-02.json` | `3` |
| `fp-dex-registry.json` | `3` |
| `re-002-node115-state-rmp-records.json` | `3` |
| `serde-field-visitors.json` | `3` |
| `trading-state-encoders.json` | `3` |
| `dep-rust-core-map-owner-drops.json` | `2` |
| `dep-rust-core-spot-state-drop.json` | `2` |
| `deps-deficit-bridge-jobs-p15.json` | `2` |
| `harness-rematch-03.json` | `2` |
| `re-002-node115-json-record-writers.json` | `2` |
| `re-007-node115-margin-table-ids-action.json` | `2` |
| `re-007-node115-spot-uncovered-orders.json` | `2` |
| `risk-oracle-result-drop.json` | `2` |
| `vaults-p01.json` | `2` |
| `abci-p02.json` | `1` |
| `dep-rust-core-clearinghouse-tail-drop.json` | `1` |
| `dep-rust-core-spot-state-iter-drop.json` | `1` |
| `dep-vendored-crates-05.json` | `1` |
| `fp-vaults.json` | `1` |
| `owned-tree-map-readers.json` | `1` |
| `re-007-node115-clearinghouse-json-first.json` | `1` |
| `re-007-node115-clearinghouse-json-second.json` | `1` |
| `re-007-node115-genesis-checks.json` | `1` |
| `re-007-node115-outcome-split-plan.json` | `1` |
| `re-007-node115-question-duplicate-check.json` | `1` |
| `re-007-node115-spot-clearinghouse-json-first.json` | `1` |
| `re-010-node115-exchange-median-and-any.json` | `1` |
| `risk-deficit-bridge-helper.json` | `1` |
| `risk-health-entry.json` | `1` |
| `risk-net-value-mode.json` | `1` |
| `risk-side-margin-swap.json` | `1` |
| `risk-user-time-touch.json` | `1` |
| `state-sequence-writers.json` | `1` |
| `vendored-crates-p16-perp-user-state-vec.json` | `1` |
