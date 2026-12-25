# RE-010-i3919-exchange-relocations-wave3

- **Issue:** #3919 (`exchange`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `249` registered `exchange` windows (`109` template families + `123` symbol/ELF singletons; `772,781 B` total span)
- **Zero-Peeking Relocations Placed:** `1,860` (`0` mismatches; `10,019` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `elf_got_dyn`: `296`, `elf_plt`: `105`, `non_s5_sym`: `790`, `tmpl_got_glob_dat`: `44`, `tmpl_got_rel_runtime`: `534`, `tmpl_plt`: `91`
- **Raw-Equal Gain:** `728,821 B -> 736,024 B` (**`+7,203 B`**, `95.24%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`3` windows (`1,625 B`)**
- **Held-Out Disjoint Witnesses:** `262` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `cae3b479e6033d9025feaa434fbd90eebef3533294df3e1c2ac0ac2a0b365391`

## Verification & Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-010-i3919-exchange-relocations-wave3/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_exchange_i3919_relocations_wave3_115.py
```

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-exchange.json` | `59` |
| `dep-vendored-crates-06.json` | `11` |
| `deps-wave-3929.json` | `9` |
| `exchange-wide-seq.json` | `9` |
| `harness-rematch-03.json` | `9` |
| `dep-rust-core-02.json` | `8` |
| `assets-p02.json` | `7` |
| `dep-rust-alloc-02.json` | `6` |
| `exchange-p01.json` | `6` |
| `fp-foundation.json` | `6` |
| `action-dispatch-p02.json` | `5` |
| `exchange-perp-row-iter.json` | `5` |
| `re-002-node115-json-record-writers.json` | `5` |
| `deps-content-decoders-p06.json` | `4` |
| `re-010-node115-exchange-readers.json` | `4` |
| `abci-p02.json` | `3` |
| `action-wire-i3912-indexmap-clones.json` | `3` |
| `agent-rmp-sequences.json` | `3` |
| `dep-vendored-crates-05.json` | `3` |
| `fp-action-dispatch.json` | `3` |
| `fp-action-wire.json` | `3` |
| `fp-fees.json` | `3` |
| `risk-clearinghouse-pretty.json` | `3` |
| `trading-core-alt-w1.json` | `3` |
| `abci-p01.json` | `2` |
| `alt-trading-state-json-decoders.json` | `2` |
| `byte-windows.json` | `2` |
| `deps-p12-rayon-slice-helper.json` | `2` |
| `exchange-approve-agent.json` | `2` |
| `exchange-perp-map-unwind.json` | `2` |
| `exchange-settled-result-width.json` | `2` |
| `exchange-signer-error-drop.json` | `2` |
| `fp-abci-3923-dec24-funding-mark-collect.json` | `2` |
| `fp-dex-registry.json` | `2` |
| `re-010-i3919-outcome-deployer-register.json` | `2` |
| `re-010-node115-exchange-backstop-caller.json` | `2` |
| `re-010-node115-exchange-decimal-votes.json` | `2` |
| `re-010-node115-exchange-end-block-action.json` | `2` |
| `re-010-node115-locus-json-readers.json` | `2` |
| `re-010-node115-locus-msgpack-readers.json` | `2` |
| `re-010-node115-user-state-json.json` | `2` |
| `trading-state-encoders.json` | `2` |
| `vaults-3925-dec24.json` | `2` |
| `alt-state-type-decoders.json` | `1` |
| `dep-exchange-p02.json` | `1` |
| `dep-rmp-agent-tracker-p09.json` | `1` |
| `dex-registry-role-default.json` | `1` |
| `exchange-borrowed-quantity.json` | `1` |
| `exchange-cloid16.json` | `1` |
| `exchange-gas-auction-entry.json` | `1` |
| `exchange-l1map-retain-reset.json` | `1` |
| `exchange-leader-open-vaults.json` | `1` |
| `exchange-market-fold-context.json` | `1` |
| `exchange-outcome-spec-pretty.json` | `1` |
| `exchange-staged-entries.json` | `1` |
| `fp-p14-reserve-json.json` | `1` |
| `fp-p14-state-encoders.json` | `1` |
| `fp-risk.json` | `1` |
| `harness-rematch-05.json` | `1` |
| `re-002-node115-json-spot-order-records.json` | `1` |
| `re-010-node115-abstraction-outcome.json` | `1` |
| `re-010-node115-abstraction-perp-counted.json` | `1` |
| `re-010-node115-abstraction-perp-order.json` | `1` |
| `re-010-node115-abstraction-wrappers.json` | `1` |
| `re-010-node115-exchange-backstop-orders.json` | `1` |
| `re-010-node115-exchange-state-json-copy.json` | `1` |
| `re-010-node115-locus-byte-visitor.json` | `1` |
| `re-010-node115-outcome-tracker-json-first.json` | `1` |
| `re-010-node115-perp-notional-fold-1340.json` | `1` |
| `re-010-node115-settled-history-json-first.json` | `1` |
| `rust-alloc-keyset-filter-collect.json` | `1` |
| `small-deps-p01.json` | `1` |
| `storage-p01-rebuilds.json` | `1` |
| `vendored-p18-pending-agent-removals.json` | `1` |
