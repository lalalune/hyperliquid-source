# RE-010-i3912-action-wire-relocations-wave2

- **Issue:** #3912 (`action-wire`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `1514` registered `action-wire` windows (`635` template families + `178` symbol-oracle singletons; `1,555,438 B` total span)
- **Zero-Peeking Relocations Placed:** `8,400` (`0` mismatches; `23,087` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `non_s4_sym`: `1,724`, `tmpl_got_glob_dat`: `1,417`, `tmpl_got_rel_2w`: `4,366`, `tmpl_plt`: `893`
- **Raw-Equal Gain:** `1,436,799 B -> 1,470,026 B` (**`+33,227 B`**, `94.51%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`130` windows (`39,405 B`)**
- **Held-Out Disjoint Witnesses:** `1124` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `804e6e6819745e0a6dc0ad3b17276799e4004d59410e93e55f810982ec3da942`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-action-wire.json` | `1184` |
| `fp-foundation.json` | `56` |
| `dep-vendored-crates-06.json` | `39` |
| `dep-rust-core-01.json` | `25` |
| `action-wire-vec-vote-rmp.json` | `16` |
| `action-wire-tagged-vote-rmp.json` | `14` |
| `serde-family-b.json` | `13` |
| `dep-vendored-crates-05.json` | `11` |
| `fp-action-dispatch.json` | `11` |
| `byte-windows.json` | `9` |
| `abci-p01.json` | `8` |
| `action-wire-vec-vote-joins.json` | `8` |
| `dep-rust-alloc-01.json` | `7` |
| `harness-rematch-01.json` | `7` |
| `action-wire-i3912-serializers-rmp0814.json` | `6` |
| `deps-wave-3929.json` | `6` |
| `fde-twins-dependency.json` | `6` |
| `action-wire-i3912-traits-clone-debug.json` | `5` |
| `alt-state-type-extras.json` | `5` |
| `aw-oid-global-set-readers.json` | `5` |
| `dep-hip3-l1map-entries.json` | `4` |
| `fp-fees.json` | `4` |
| `re-005-node115-outcome-eq-units.json` | `4` |
| `abci-p02.json` | `3` |
| `action-wire-shared-vote-keys.json` | `3` |
| `dep-vendored-crates-p12.json` | `3` |
| `fam-a-order-decoders.json` | `3` |
| `fp-dex-registry.json` | `3` |
| `fp-p11-validator-profile-json.json` | `3` |
| `re-005-node115-register-asset-content-json.json` | `3` |
| `vaults-p01.json` | `3` |
| `action-dispatch-p02.json` | `2` |
| `action-wire-i3912-direct-serializers.json` | `2` |
| `action-wire-i3912-vault-change-rmp.json` | `2` |
| `aw-tagged-map-variants.json` | `2` |
| `harness-rematch-03.json` | `2` |
| `re-005-node115-content-enum-readers.json` | `2` |
| `re-005-node115-seqmap-oid-visitors.json` | `2` |
| `action-wire-3912-dec24.json` | `1` |
| `action-wire-data-wrapper.json` | `1` |
| `action-wire-i3912-action-clone.json` | `1` |
| `action-wire-i3912-dash-triple-try-from.json` | `1` |
| `action-wire-i3912-vote-global-parse-number.json` | `1` |
| `action-wire-try-collect-l1map.json` | `1` |
| `action-wire-vote-collections.json` | `1` |
| `agy-wire-delayed-action.json` | `1` |
| `assets-p02.json` | `1` |
| `bridge-p01.json` | `1` |
| `dep-content-oracle-pairs-p10.json` | `1` |
| `dep-rust-core-02.json` | `1` |
| `dep-rust-core-p07-drops.json` | `1` |
| `dep-rust-std.json` | `1` |
| `exchange-p01.json` | `1` |
| `harness-rematch-02.json` | `1` |
| `oracle-key-json-writers.json` | `1` |
| `order-json-writers.json` | `1` |
| `re-002-node115-json-spot-order-records.json` | `1` |
| `re-005-node115-set-bole-pretty-json.json` | `1` |
| `re-005-node115-vote-action-clone-two-units.json` | `1` |
| `re-010-node115-exchange-state-clones.json` | `1` |
| `serialization-template-role.json` | `1` |
