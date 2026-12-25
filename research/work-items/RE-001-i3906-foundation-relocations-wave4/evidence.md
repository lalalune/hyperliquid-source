# RE-001-i3906-foundation-relocations-wave4

- **Issue:** #3906 (`foundation`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `2432` `foundation` windows (`1662` first-party `foundation` + `770` newly `100.00%` raw-equal `foundation` windows) across `1091` masked-body template families (`1,411,990 B` total span)
- **Zero-Peeking Relocations Placed:** `9,538` (`0` mismatches; `17,236` surviving per-instance relocs honestly retained)
- **Placement Breakdown by Pure Rule:** `got_glob_dat`: `440`, `plt`: `2,278`, `universal_witness_sym_ge100`: `6,820`
- **Raw-Equal Gain:** `1,311,640 B -> 1,348,378 B` (**`+36,738 B`**, `95.49%` raw-equal; first-party `foundation` gain: **`+28,108 B`**)
- **Newly 100.00% Raw-Equal Windows:** **`774` windows (`144,304 B`)**
- **Held-Out Disjoint Witnesses:** `1642` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `da7c58ca2d936ab40ef7060fd55eab3d3ec2fca0905e0b8dfea88537d75a9616`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-foundation.json` | `982` |
| `dep-rust-core-02.json` | `194` |
| `foundation-same-destination-duplicates.json` | `141` |
| `byte-windows.json` | `116` |
| `fde-twins-foundation.json` | `112` |
| `foundation-smallmap-content-wave5.json` | `91` |
| `harness-rematch-01.json` | `81` |
| `foundation-upper-l1map-drop-variants.json` | `77` |
| `alt-trading-state-json-decoders.json` | `62` |
| `foundation-l1map-rmp-visitors.json` | `52` |
| `fp-dex-registry.json` | `47` |
| `p06-l1map-readers.json` | `43` |
| `foundation-struct-drop-glue.json` | `38` |
| `dep-rust-alloc-02.json` | `30` |
| `deps-wave-3929.json` | `30` |
| `fp-action-wire.json` | `24` |
| `foundation-small-map-json-wave2.json` | `20` |
| `foundation-small-map-json-wave3.json` | `20` |
| `foundation-p03.json` | `19` |
| `foundation-small-map-json-wave4.json` | `17` |
| `dep-rust-alloc-ring-rows.json` | `16` |
| `foundation-alt-indexmap-dupkey-wave1.json` | `14` |
| `rust-alloc-p03-row-layouts.json` | `14` |
| `dep-vendored-crates-06.json` | `13` |
| `dep-rust-alloc-unit-split.json` | `11` |
| `dep-rust-alloc-01.json` | `9` |
| `foundation-buffer-chains.json` | `9` |
| `foundation-json-harness-neighbours.json` | `9` |
| `foundation-tagged-buffers.json` | `9` |
| `exchange-p01.json` | `8` |
| `harness-rematch-05.json` | `7` |
| `action-wire-i3912-traits-clone-debug.json` | `5` |
| `alt-trading-state-json-w2.json` | `5` |
| `harness-rematch-02.json` | `4` |
| `integrated-node.json` | `4` |
| `rust-alloc-p03-drop-layouts.json` | `4` |
| `abci-p01.json` | `3` |
| `deps-wave-join-jobdrops.json` | `3` |
| `foundation-l1map-insert-wave4.json` | `3` |
| `foundation-l1map-nested-u64-rows.json` | `3` |
| `harness-rematch-03.json` | `3` |
| `rust-alloc-p03-unit-splits.json` | `3` |
| `rust-core-p02-state-drops.json` | `3` |
| `action-wire-i3912-direct-decoders-w2.json` | `2` |
| `dep-rust-core-drop-glue.json` | `2` |
| `dep-rust-core-insertion-sorts.json` | `2` |
| `foundation-l1map-rmp-visitors-2.json` | `2` |
| `foundation-l1map-rmp-visitors-evm-user.json` | `2` |
| `foundation-nested-buffers.json` | `2` |
| `foundation-owned-storage.json` | `2` |
| `foundation-paired-list-ownership.json` | `2` |
| `foundation-vector-pairs.json` | `2` |
| `harness-rematch-features.json` | `2` |
| `owned-tree-map-readers.json` | `2` |
| `p06-dropglue-byval.json` | `2` |
| `rust-core-p08-half-guard-drop.json` | `2` |
| `serde-family-b.json` | `2` |
| `transport-connection-close-reports.json` | `2` |
| `dep-rust-alloc-btree-range-search.json` | `1` |
| `dep-rust-core-drop-glue-p02.json` | `1` |
| `dep-rust-core-p07-drops.json` | `1` |
| `dep-rust-std.json` | `1` |
| `dep-sysroot-btree-sort-w1.json` | `1` |
| `dep-vendored-crates-p13.json` | `1` |
| `deploy-action-content.json` | `1` |
| `evm-3918-dec24.json` | `1` |
| `evm-rpc-server-macro.json` | `1` |
| `foundation-crit-msg-trackers.json` | `1` |
| `foundation-json-map-row48.json` | `1` |
| `foundation-l1map-owned-iter-drop.json` | `1` |
| `foundation-l1map-remove-cgu.json` | `1` |
| `foundation-level-result.json` | `1` |
| `foundation-list-node-strides.json` | `1` |
| `foundation-nested-box-selector.json` | `1` |
| `foundation-nested-stride-112.json` | `1` |
| `foundation-p07-fam-a-bytes-rows.json` | `1` |
| `foundation-p07-json-second-band-b.json` | `1` |
| `foundation-p07-json-second-band.json` | `1` |
| `foundation-reader-buffer-pairs.json` | `1` |
| `foundation-rmp-result-dispatch.json` | `1` |
| `foundation-row304.json` | `1` |
| `foundation-signature-visit-seq.json` | `1` |
| `foundation-small-map-drop-strides.json` | `1` |
| `foundation-smallmap-reset.json` | `1` |
| `foundation-split-off-u256.json` | `1` |
| `foundation-twap-heap-visit-seq.json` | `1` |
| `foundation-user-state-visit-seq.json` | `1` |
| `foundation-vec-embedded-144.json` | `1` |
| `foundation-weak-values.json` | `1` |
| `harness-rematch-04.json` | `1` |
| `harness-rematch-06.json` | `1` |
| `json-order-core.json` | `1` |
| `json-spot-outcome.json` | `1` |
| `p06-l1map-insert-entry.json` | `1` |
| `p06-rayon-jobresult-drop.json` | `1` |
| `p06-state-drops-ptr.json` | `1` |
| `re-002-node115-ring-row-collectors.json` | `1` |
| `rust-core-p06-p05-drops.json` | `1` |
| `rust-core-state-type-drop-glue.json` | `1` |
| `transport-paired-report-writers.json` | `1` |
| `vendored-crates-p16.json` | `1` |
| `vendored-p05-json-access.json` | `1` |
