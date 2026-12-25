# RE-003 #3929 · Data that registered functions own, from offline builds

- **Component**: whole-ELF data coverage. Every window has the owner of the function that refers to it
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which uncovered `.rodata`, `.data.rel.ro` and `.gcc_except_table` bytes of registered functions does an
  offline build without registry dependencies give?
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; `opt-level = 3`,
  `overflow-checks`, `lto = "thin"` from the profile of each harness
- **Static only**: the node is parsed. Harness crates are compiled, never linked or run.
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

9,406 records in 9,226 windows, 567,246 bytes; 279,357 bytes belong to first-party functions.

| Kind | Records | Bytes | Source of the bytes |
|---|---:|---:|---|
| Exception tables (`.gcc_except_table`) | 4,511 | 312,179 | as compiled |
| Jump tables (`.rodata`) | 577 | 173,832 | case offsets compiled, **cells placed** |
| Entries of mergeable sections (`.rodata`) | 361 | 5,451 | as compiled |
| Complete data sections (`.rodata`, `.data.rel.ro`) | 3,957 | 75,784 | as compiled; 7,000 B are pointer slots recorded as relocations |

| Harness | Units | Objects | Functions bound | Records | Bytes |
|---|---:|---:|---:|---:|---:|
| `RE-002-node115-deps-wave-deployments` | - | 77 | 32,697 | 383 | 23,588 |
| `RE-002-node115-elf-json-struct-readers` | - | 87 | 4,081 | 152 | 3,902 |
| `RE-001-node115-foundation-small-map-json-wave4` | - | 48 | 5,238 | 36 | 3,362 |
| `RE-010-alt-action-serializers/harness` | - | 495 | 6,790 | 237 | 3,145 |
| `RE-010-i3919-exchange-state-readers/harness` | - | 78 | 46,509 | 978 | 49,371 |
| `RE-008-alt-token-info-decoders/harness` | - | 51 | 52,846 | 529 | 55,221 |
| `RE-001-node115-foundation-l1-map-serde-visitors/harness` | - | 324 | 55,077 | 489 | 25,673 |
| `RE-002-node115-rayon-bridge-jobs` | - | 53 | 2,847 | 189 | 9,965 |
| `RE-002-node115-vendored-p16-json-readers` | - | 92 | 5,179 | 62 | 3,274 |
| `RE-001-node115-alt-vote-ordering` | - | 27 | 1,535 | 62 | 6,288 |
| `RE-005-node115-vote-msgpack-serializers/third` | - | 264 | 4,732 | 150 | 7,271 |
| `RE-008-alt-state-type-decoders/harness/evm` | - | 45 | 41,877 | 242 | 6,722 |
| `RE-002-node115-alloc-p03-unit-splits` | - | 225 | 8,680 | 144 | 7,208 |
| `RE-001-node115-bytes-visit-seq-perpmeta/harness` | - | 51 | 51,887 | 72 | 9,379 |
| `RE-001-node115-alt-vote-clones` | - | 220 | 3,889 | 40 | 4,541 |
| `RE-008-alt-state-type-decoders/harness/artifacts` | - | 53 | 2,981 | 153 | 4,203 |
| `RE-002-node115-deps-wave-join-owners` | - | 41 | 2,531 | 77 | 4,128 |
| `RE-008-alt-state-type-decoders/harness/state` | - | 70 | 38,048 | 125 | 5,018 |
| `RE-002-node115-btree-owned-values` | - | 266 | 4,269 | 77 | 3,626 |
| `RE-001-node115-p06-l1map-readers/harness` | - | 246 | 39,420 | 68 | 2,780 |
| `RE-001-node115-state-rmp-readers/harness` | - | 252 | 53,299 | 61 | 16,718 |
| `RE-008-node115-vendored-p02-decoders/harness` | - | 241 | 53,804 | 217 | 17,225 |
| `RE-010-alt-action-deserializers/harness` | - | 437 | 45,252 | 42 | 4,348 |
| `RE-001-node115-state-json-readers/harness` | - | 256 | 17,823 | 132 | 6,211 |
| `RE-008-alt-user-state-rows/harness` | - | 51 | 52,817 | 0 | 0 |
| `RE-008-alt-userdata-reader-p02/harness` | - | 236 | 49,162 | 6 | 6,279 |
| `RE-008-alt-pair-contexts/harness` | - | 51 | 52,144 | 84 | 15,940 |
| `RE-008-node115-p02-px-level-pairs/harness` | - | 323 | 55,015 | 20 | 6,497 |
| `RE-008-node115-container-instances/harness` | - | 67 | 45,807 | 14 | 6,700 |
| `RE-001-node115-l1map-hinted-rows/harness` | - | 51 | 51,644 | 42 | 1,007 |
| `RE-002-node115-contract-address-overlay-reader/harness` | - | 53 | 21,472 | 8 | 2,294 |
| `RE-001-i3928-heartbeat-jailing-config-decode/harness` | - | 51 | 51,834 | 8 | 2,071 |
| `RE-007-node115-serde-field-visitors-2/harness` | - | 1 | 32 | 11 | 1,488 |
| `RE-002-node115-deps-wave-tasks` | - | 95 | 3,134 | 21 | 757 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness` | - | 241 | 52,872 | 0 | 0 |
| `RE-008-node115-serde-json-newtype-variant/harness` | - | 331 | 2,993 | 32 | 504 |
| `RE-010-node115-signature-tracker-json/harness` | - | 271 | 12,941 | 4 | 236 |
| `RE-001-node115-vendored-p05-json-access/harness` | - | 256 | 18,149 | 28 | 730 |
| `RE-001-node115-foundation-small-map-json-wave2` | - | 103 | 6,249 | 6 | 792 |
| `RE-005-i3912-indexmap-clones/harness` | - | 72 | 4,899 | 0 | 0 |
| `RE-001-node115-alloc-l1map-set-clone-subtree/probe` | - | 223 | 3,100 | 0 | 0 |
| `RE-002-node115-vendored-p05-content-rows` | - | 78 | 32,700 | 54 | 2,601 |
| `RE-002-node115-trading-state-encoders/harness` | - | 280 | 7,353 | 263 | 1,309 |
| `RE-002-node115-vendored-p20-rmp-containers` | - | 202 | 5,154 | 3 | 48 |
| `RE-001-node115-state-type-drop-glue/harness` | - | 63 | 8,507 | 7 | 196 |
| `RE-015-node115-info-api-identity-batch-11/harness` | - | 294 | 2,276 | 12 | 1,875 |
| `RE-002-node115-serde-family-b/harness` | 16@second,content | 134 | 17,515 | 840 | 44,900 |
| `RE-010-alt-action-serializers/harness` | 3@separate-unit,inline-maps | 293 | 4,953 | 77 | 6,803 |
| `RE-002-node115-serde-family-b/harness` | 16@rmp,content | 134 | 53,104 | 177 | 10,006 |
| `RE-010-alt-action-serializers/harness` | 7@inline-maps | 370 | 6,377 | 68 | 1,613 |
| `RE-002-node115-elf-json-struct-readers` | -@second | 87 | 3,589 | 88 | 5,200 |
| `RE-002-node115-deps-wave-alloy-serde` | 8@pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped | 260 | 32,275 | 132 | 2,384 |
| `RE-002-node115-deps-wave-tasks` | 1@blocks | 38 | 2,325 | 49 | 751 |
| `RE-010-alt-action-serializers/harness` | 4@inline-maps | 311 | 5,676 | 3 | 63 |
| `RE-010-alt-trading-state-json-decoders/harness` | -@alt_trading_json_decode/second | 252 | 15,274 | 45 | 2,724 |
| `RE-002-node115-serde-family-b/harness` | 16@json,content | 134 | 17,587 | 25 | 1,227 |
| `RE-010-alt-action-serializers/harness` | 4@separate-unit | 311 | 6,330 | 2 | 40 |
| `RE-010-i3919-exchange-state-readers/harness` | 10@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo | 123 | 50,618 | 161 | 16,510 |
| `RE-010-i3919-exchange-state-readers/harness` | 16@no-default,rmp,json,book,exchange,fam_a_decode/sizes,second,walk-hi | 150 | 52,097 | 165 | 10,675 |
| `RE-008-alt-state-type-decoders/harness/state` | -@json,vote-rows | 70 | 10,506 | 54 | 2,900 |
| `RE-008-alt-state-type-decoders/harness/state` | -@full | 70 | 52,553 | 11 | 2,094 |
| `RE-008-alt-state-type-decoders/harness/state` | -@json,io-drop-value | 70 | 8,246 | 17 | 1,040 |
| `RE-002-node115-deps-wave-tasks` | 1@tokio=2 | 39 | 2,670 | 142 | 7,590 |
| `RE-010-i3919-exchange-state-readers/harness` | 3@no-default,rmp,book,exchange,fam_a_decode/sizes,walk-hi,plain | 66 | 45,277 | 73 | 6,514 |
| `RE-001-node115-foundation-small-map-json-wave4` | 4@drop_by_reference | 48 | 5,251 | 67 | 7,105 |
| `RE-002-node115-deps-wave-tasks` | 1@blocks,tokio=16 | 53 | 2,777 | 36 | 3,958 |
| `RE-010-node115-signature-tracker-json/harness` | -@second | 271 | 13,619 | 52 | 5,499 |
| `RE-010-alt-action-deserializers/harness` | 4 | 301 | 44,391 | 53 | 3,676 |
| `RE-010-i3919-exchange-state-readers/harness` | 6@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo,plain | 95 | 49,864 | 30 | 1,923 |
| `RE-002-node115-vendored-p16-json-readers` | -@second | 92 | 5,281 | 43 | 3,276 |
| `RE-010-alt-action-serializers/harness` | 3 | 293 | 6,142 | 2 | 128 |
| `RE-010-alt-action-serializers/harness` | 6 | 349 | 6,368 | 3 | 56 |
| `RE-010-alt-action-deserializers/harness` | 5 | 318 | 44,620 | 15 | 313 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness` | -@value-drops | 241 | 52,898 | 10 | 774 |
| `RE-002-node115-alloc-p03-unit-splits` | 2 | 213 | 6,088 | 10 | 314 |
| `RE-002-node115-trading-state-encoders/harness` | 24 | 382 | 7,809 | 31 | 1,455 |
| `RE-002-node115-trading-state-encoders/harness` | 10 | 320 | 7,798 | 6 | 206 |
| `RE-002-node115-alloc-p03-next-layouts` | 16@kv | 235 | 2,718 | 14 | 626 |
| `RE-002-node115-rayon-bridge-jobs` | 4 | 42 | 2,705 | 15 | 735 |
| `RE-001-i3926-str-u64-dedup-by/probe.rs` | 16 | 16 | 813 | 27 | 741 |
| `RE-001-node115-base-l1map-from-iter/probe.rs` | 16 | 16 | 800 | 0 | 0 |
| `RE-001-node115-p08-small-drops/probe/main.rs` | 16 | 32 | 2,015 | 5 | 109 |
| `RE-001-node115-trailing-retracement-debug/i17price.rs` | 16 | 30 | 1,228 | 20 | 262 |
| `RE-009-node115-abci-round-outcome-map/probe/outcomes.rs` | 16 | 24 | 1,592 | 8 | 227 |
| `RE-002-i3929-rust-core-drop-layouts/drops.rs` | 16 | 35 | 3,450 | 8 | 392 |
| `RE-002-node115-rust-core-drop-glue/probe/main.rs` | 16 | 30 | 1,965 | 0 | 0 |
| `RE-009-node115-abci-history-split-off/probe/round.rs` | 16 | 24 | 1,465 | 5 | 349 |
| `RE-001-node115-market-quantity-debug/qty.rs` | 16 | 23 | 1,187 | 0 | 0 |
| `RE-008-node115-staking-identity-batch-25/probe.rs` | 16 | 16 | 383 | 5 | 134 |
| `RE-002-node115-rust-core-enum-drops/probe/main.rs` | 16 | 29 | 1,524 | 0 | 0 |
| `RE-008-i3928-l1map-option-vec-row-115/probe.rs` | 16 | 16 | 340 | 6 | 254 |
| `RE-002-i3929-sysroot-sort-vdq-census/harness/sort_key.rs` | 16 | 16 | 989 | 1 | 20 |
| `RE-001-node115-foundation-seqmap-debug-direct/probe.rs` | 16 | 35 | 1,622 | 10 | 340 |
| `RE-009-node115-abci-round-outcome-map/probe/rounds.rs` | 16 | 35 | 1,502 | 1 | 49 |
| `RE-002-i3929-sysroot-sort-vdq-census/harness/sort_extra.rs` | 16 | 16 | 573 | 0 | 0 |
| `RE-002-node115-core-debug-partials/probe/main.rs` | 16 | 28 | 1,343 | 2 | 23 |
| `RE-001-node115-seqmap-debug/probe.rs` | 16 | 35 | 1,620 | 0 | 0 |
| `RE-008-staking-row208-3bcbc80/probe.rs` | 16 | 16 | 167 | 6 | 270 |
| `RE-008-i3928-l1map-dedup-by-115/probe.rs` | 16 | 16 | 274 | 0 | 0 |
| `RE-001-tier-clone-3921d90/lib.rs` | 16 | 33 | 1,442 | 3 | 219 |
| `RE-001-vector-drains-393bb00/state.rs` | 16 | 28 | 1,426 | 0 | 0 |
| `RE-008-node115-l1map-vote-dedup/probe.rs` | 16 | 16 | 211 | 4 | 147 |
| `RE-001-nested-clone-3924260/state.rs` | 16 | 27 | 1,412 | 2 | 242 |
| `RE-001-node115-foundation-vecdeque-insert-variants/harness/probe.rs` | 16 | 5 | 42 | 4 | 148 |
| `RE-001-node115-first-party-debug-wave1-census/main.rs` | 16 | 25 | 3,201 | 15 | 180 |
| `RE-010-i3919-perp-row-iter/option.rs` | 16 | 9 | 35 | 2 | 24 |
| `RE-009-node115-abci-outcome-map-insert/probe/first.rs` | 16 | 27 | 1,393 | 1 | 81 |
| `RE-001-i3919-l1map-from-iter-more/probe.rs` | 16 | 16 | 813 | 0 | 0 |
| `RE-008-i3928-try-process-collect-115/probe.rs` | 16 | 8 | 505 | 4 | 128 |
| `RE-010-i3912-user-outcome-match/outcome.rs` | 16 | 11 | 10 | 2 | 32 |
| `RE-010-node115-venue-name-handlers/main.rs` | 16 | 24 | 1,463 | 12 | 373 |
| `RE-007-node115-margin-comparison/probe.rs` | 16 | 16 | 136 | 5 | 163 |
| `RE-010-node115-pair-clone-handlers/main.rs` | 16 | 24 | 1,469 | 3 | 60 |
| `RE-010-node115-result-wrap-handlers/main.rs` | 16 | 22 | 1,172 | 0 | 0 |
| `RE-010-i3919-perp-map-unwind/probe.rs` | 16 | 9 | 13 | 4 | 48 |
| `RE-010-i3912-vecdeque-debug/main.rs` | 16 | 28 | 1,194 | 0 | 0 |
| `RE-009-node115-abci-outcome-map-conversions/probe/slots.rs` | 16 | 25 | 1,397 | 2 | 66 |
| `RE-010-node115-perp-notional-fold/probe.rs` | 16 | 10 | 63 | 2 | 98 |
| `RE-001-i3929-owned-map-row88/probe.rs` | 16 | 9 | 162 | 2 | 66 |
| `RE-001-foundation-range-2dbda10/probe.rs` | 16 | 7 | 12 | 8 | 366 |
| `RE-006-node115-orderbook-fde-rebuild/lib_jem.rs` | 16 | 16 | 218 | 0 | 0 |
| `RE-001-node115-alloc-btree-range-search/probe.rs` | 16 | 7 | 12 | 0 | 0 |
| `RE-001-i3929-pair104-second72/probe.rs` | 1 | 20 | 1,383 | 2 | 66 |
| `RE-012-node115-alloc-p02-vec-drops/probe/main.rs` | 16 | 28 | 1,733 | 3 | 87 |
| `RE-001-i3929-row-stride-registers/probe.rs` | 16 | 24 | 1,424 | 2 | 74 |
| `RE-010-node115-gossip-bid-validate/main.rs` | 16 | 22 | 1,171 | 0 | 0 |
| `RE-001-i3906-cache-iterator24/probe.rs` | 16 | 29 | 1,438 | 2 | 74 |
| `RE-002-i11390-sort48-quicksort-drift/src/lib.rs` | 16 | 11 | 5 | 1 | 15 |
| `RE-010-i3919-cursor-payload/probe.rs` | 16 | 4 | 164 | 3 | 54 |
| `RE-008-i3928-staking-user-state-115/enc.rs` | 16 | 3 | 38 | 0 | 0 |
| `RE-001-i3929-vector-count-offsets/probe.rs` | 16 | 24 | 1,170 | 2 | 66 |
| `RE-010-i3919-perp-row-iter/probe.rs` | 16 | 9 | 20 | 0 | 0 |
| `RE-009-node115-abci-outcome-map-insert/probe/second.rs` | 16 | 27 | 1,405 | 1 | 129 |
| `RE-001-node115-vote-reset-2db0900/probe.rs` | 16 | 8 | 82 | 2 | 74 |
| `RE-001-node115-alloc-vecdeque-insert-offset-variants/harness/probe.rs` | 16 | 5 | 31 | 1 | 37 |
| `RE-001-i3929-pair-clone-precondition/probe.rs` | 16 | 24 | 1,380 | 4 | 122 |
| `RE-010-node115-l1map-row224-collect/probe.rs` | 16 | 16 | 153 | 2 | 90 |
| `RE-008-node115-l1map-from-iter-batch-26/probe.rs` | 16 | 16 | 297 | 2 | 85 |
| `RE-008-node115-block-msg-drop-2df91e0/source/main.rs` | 1 | 20 | 1,378 | 1 | 41 |
| `RE-006-node115-orderbook-p03-timed-spot-place-aligned/timed.rs` | 16 | 33 | 1,738 | 0 | 0 |
| `RE-010-node115-l1map-dedup-row104/probe.rs` | 16 | 16 | 474 | 0 | 0 |
| `RE-006-node115-orderbook-p03-timed-perp-place-exm/timed.rs` | 16 | 33 | 1,738 | 0 | 0 |
| `RE-004-node115-stake-delta/probe.rs` | 16 | 15 | 68 | 3 | 48 |
| `RE-010-node115-l1map-dedup-rows/probe.rs` | 16 | 16 | 437 | 0 | 0 |
| `RE-004-node115-i3908-pair-a/side.rs` | 16 | 4 | 155 | 2 | 42 |
| `RE-004-i3908-perp-quantity-fmt/probe.rs` | 16 | 23 | 1,170 | 2 | 2 |
| `RE-004-i3908-assets-token-info-serializers-wave1/token_info_serializers.rs` | 16 | 24 | 1,222 | 3 | 63 |
| `RE-001-node115-residual-map-debug/mapfmt.rs` | 1 | 20 | 1,287 | 3 | 45 |
| `RE-011-i3918-precompile-routing/provider.rs` | 16 | 9 | 17 | 3 | 73 |
| `RE-001-i3906-deque-fold-width/probe.rs` | 16 | 30 | 1,438 | 0 | 0 |
| `RE-001-node115-foundation-io-diagnostics/formatters.rs` | 16 | 27 | 1,208 | 3 | 32 |
| `RE-002-node115-rust-core-l1map-struct-drops/probe/main.rs` | 16 | 8 | 568 | 3 | 143 |
| `RE-001-ring-clones-38dd950/optional.rs` | 16 | 34 | 1,448 | 0 | 0 |
| `RE-001-i3906-erased-rows/probe.rs` | 16 | 7 | 100 | 5 | 107 |
| `RE-001-node115-chain-hints/probe.rs` | 16 | 32 | 1,211 | 0 | 0 |
| `RE-001-node115-result-debug-lists/i17res.rs` | 16 | 27 | 1,195 | 2 | 5 |
| `RE-008-node115-agy-consensus-b2/source/config_clone/main.rs` | 16 | 24 | 1,387 | 1 | 49 |
| `RE-008-i3926-action-wire-try-collect-l1map/probe.rs` | 16 | 35 | 2,247 | 1 | 29 |
| `RE-001-node115-snapshot-slice-2315b70/main.rs` | 16 | 9 | 199 | 1 | 29 |
| `RE-002-node115-state-tree-writers-c/harness` | - | 268 | 9,405 | 294 | 5,694 |
| `RE-002-node115-base-json-value-readers/harness` | - | 249 | 16,595 | 10 | 1,334 |
| `RE-002-node115-p11-l4-rmp-field-writers/harness` | - | 248 | 2,760 | 13 | 113 |
| `RE-001-node115-p06-rmp-pair-vec-visitor/probe` | - | 98 | 25,921 | 9 | 541 |
| `RE-009-node115-file-utils` | - | 392 | 15,814 | 33 | 816 |
| `RE-009-node115-abci-collection-state-writers/probe` | - | 324 | 2,809 | 9 | 456 |
| `RE-002-node115-btree-once-wave2-census/harness` | - | 225 | 5,258 | 4 | 139 |
| `RE-002-node115-p07-half-row-map-fold` | - | 222 | 2,054 | 4 | 108 |
| `RE-002-node115-p07-book-user-states/harness` | - | 267 | 7,095 | 7 | 310 |
| `RE-002-node115-vendored-p16-indexmap-retain/harness` | - | 228 | 2,309 | 3 | 106 |
| `RE-001-node115-l1map-rmp-visitors-evm/harness` | - | 234 | 41,769 | 3 | 131 |
| `RE-002-node115-render-children-fold/harness` | - | 224 | 2,096 | 4 | 130 |
| `RE-002-i3920-p01-half-row-fold-plain` | - | 222 | 2,024 | 2 | 54 |
| `RE-001-node115-foundation-tracker-load-paths/harness` | - | 320 | 29,732 | 16 | 515 |
| `RE-011-i3921-info-api-json-serializers-wave2-115` | - | 280 | 2,261 | 48 | 564 |
| `RE-004-i3908-p02l-journal-writer/harness` | - | 316 | 2,564 | 4 | 164 |
| `RE-005-node115-wave20-serde-core-census/harness` | - | 223 | 30,892 | 3 | 147 |
| `RE-005-i3907-serialization-drops-and-decoders-wave2` | - | 210 | 1,975 | 0 | 0 |
| `RE-001-node115-foundation-remove-dir-if-dir` | - | 227 | 2,330 | 3 | 110 |
| `RE-001-node115-lu-boxed-spawn/probe` | - | 218 | 1,979 | 5 | 205 |
| `RE-002-node115-l1map-wrap-collect` | - | 232 | 2,163 | 4 | 452 |
| `RE-006-i3915-orderbook-vecdeque-btree-wave6` | - | 250 | 2,135 | 4 | 180 |
| `RE-001-i3906-foundation-core-logic-wave2/harness` | - | 210 | 2,061 | 8 | 217 |
| `RE-001-node115-foundation-boxed-file-reader/probe` | - | 322 | 27,636 | 6 | 90 |
| `RE-009-node115-orderbook-user-order-filter/probe` | - | 227 | 2,062 | 4 | 80 |
| `RE-009-node115-abci-checkpoint-fields/probe` | - | 345 | 3,042 | 26 | 105 |
| `RE-001-i3917-bridge-request-dispatcher/probe` | - | 221 | 1,944 | 7 | 307 |
| `RE-004-node115-address-ntl-totals/harness` | - | 239 | 2,133 | 0 | 0 |
| `RE-010-i3924-action-dispatch-perp-dex-limits-wave3` | - | 223 | 1,979 | 3 | 48 |
| `RE-001-i3925-p01-deposit-shares-narrow2/harness` | - | 213 | 2,606 | 3 | 127 |
| `RE-001-bridge-vote-finish-53758a0/harness` | - | 215 | 2,434 | 4 | 212 |
| `RE-011-i3922-permit-wait/harness` | - | 265 | 3,098 | 4 | 256 |
| `RE-002-node115-l1map-row208-collect` | - | 232 | 2,140 | 3 | 81 |
| `RE-010-node115-nonce-admit-wrapper-identity/probe` | - | 35 | 712 | 6 | 96 |
| `RE-001-node115-exchange-l1map-retain-reset/probe` | - | 54 | 2,082 | 5 | 149 |
| `RE-001-node115-l1map-json-readers/harness` | - | 283 | 3,786 | 2 | 86 |
| `RE-001-i3917-bridge2-rmp-state-serialize/harness` | - | 228 | 2,764 | 15 | 162 |
| `RE-004-fees-referrer-stage/harness` | - | 227 | 2,112 | 8 | 139 |
| `RE-010-i3919-approve-agent/probe` | - | 246 | 2,091 | 4 | 124 |
| `RE-004-i3908-p02n-history-window/harness` | - | 305 | 2,115 | 3 | 117 |
| `RE-001-i3925-vaults-deposit-core-narrow/harness` | - | 225 | 2,089 | 12 | 157 |
| `RE-001-node115-first-party-ws-thinlto-wave1-census/harness` | - | 246 | 29,220 | 23 | 229 |
| `RE-002-node115-state-tree-writers-c/harness` | case:c7 | 259 | 8,606 | 62 | 2,944 |
| `RE-008-node115-cstaking-map-readers-first/harness` | case:main | 242 | 37,064 | 80 | 6,040 |
| `RE-002-node115-reserve-reader/harness` | case:two | 38 | 24,609 | 12 | 5,982 |
| `RE-010-node115-exchange-map-readers/harness` | case:second | 65 | 51,324 | 18 | 2,207 |
| `RE-010-node115-exchange-ring-clones/harness` | case:template | 217 | 6,727 | 0 | 0 |
| `RE-002-node115-spot-user-state-readers/harness` | case:eight | 44 | 26,043 | 5 | 4,383 |
| `RE-002-node115-p07-mempool-address-txs/harness` | case:RE-002-node115-p07-consthex-collectors/u9 | 259 | 8,449 | 5 | 114 |
| `RE-010-node115-locus-json-readers/harness` | case:second | 307 | 32,674 | 41 | 4,103 |
| `RE-008-node115-cstaking-map-readers/harness` | case:main | 242 | 37,016 | 57 | 3,625 |
| `RE-004-node115-direct-spot-flows/harness` | case:main | 234 | 2,727 | 4 | 2,138 |
| `RE-002-node115-abci-row-jobs/harness` | case:main-u5-u2 | 278 | 2,878 | 0 | 0 |
| `RE-006-node115-book-json-readers/state` | case:first | 136 | 45,683 | 9 | 1,893 |
| `RE-010-node115-exchange-map-readers/harness` | case:first | 65 | 51,914 | 2 | 2,338 |
| `RE-008-node115-artifact-map-readers/harness` | case:u9a | 243 | 24,010 | 56 | 1,479 |
| `RE-007-node115-clearinghouse-json-second/harness` | case:main | 258 | 7,578 | 34 | 1,902 |
| `RE-002-node115-chain-joins-shared-unit/harness` | case:main | 280 | 2,937 | 7 | 879 |
| `RE-001-node115-l1map-insert-rows/harness` | case:main | 348 | 3,696 | 9 | 485 |
| `RE-010-node115-settled-history-json-first/harness` | case:main-u6 | 68 | 2,864 | 15 | 879 |
| `RE-010-node115-exchange-map-readers/harness` | case:first_json | 65 | 51,906 | 1 | 1,533 |
| `RE-002-node115-abci-prune-helpers/harness` | case:main-u6 | 283 | 3,021 | 14 | 498 |
| `RE-006-i3915-book-json-second-band/state` | case:main | 60 | 11,080 | 12 | 1,158 |
| `RE-007-node115-clearinghouse-json-first/harness` | case:main | 261 | 7,466 | 20 | 1,344 |
| `RE-002-node115-p07-book-user-states/harness` | case:u6 | 257 | 8,281 | 2 | 116 |
| `RE-001-node115-alt-l1map-rows` | case:RE-001-node115-alt-l1map-rows-units/l1map-rows-probe-u4 | 212 | 5,647 | 1 | 14 |
| `RE-007-node115-spot-clearinghouse-json-first/harness` | case:main | 262 | 10,177 | 13 | 1,099 |
| `RE-005-node115-vote-msgpack-serializers/json` | case:RE-005-node115-vote-msgpack-serializers-units/vote_msgpack-u3 | 263 | 5,036 | 5 | 165 |
| `RE-005-node115-register-asset-content-json/harness` | case:main | 298 | 2,637 | 5 | 581 |
| `RE-010-node115-outcome-tracker-json-first/harness` | case:main | 66 | 4,900 | 16 | 845 |
| `RE-002-node115-rayon-deque-chain/harness` | case:main-u2 | 277 | 2,886 | 4 | 420 |
| `RE-002-node115-rayon-user-rows/harness` | case:joins | 241 | 3,145 | 5 | 549 |
| `RE-010-node115-exchange-readers/harness` | case:second | 311 | 37,763 | 3 | 777 |
| `RE-002-node115-p07-mempool-address-txs/harness` | case:RE-002-node115-p07-consthex-collectors/u5 | 255 | 6,854 | 6 | 152 |
| `RE-005-node115-outcome-eq-units/harness` | case:names | 36 | 1,548 | 5 | 260 |
| `RE-009-node115-abci-pending-steps/harness` | case:main-u8 | 250 | 2,539 | 0 | 0 |
| `RE-002-node115-json-state-records/harness` | case:two | 286 | 2,382 | 17 | 254 |
| `RE-010-node115-exchange-ring-clones/harness` | case:cloid | 219 | 6,900 | 0 | 0 |
| `RE-002-node115-vote-tracker-clone-subtree/harness` | case:harness-u2 | 216 | 6,404 | 5 | 371 |
| `RE-002-node115-struct-readers-value-unit/harness` | case:meta | 40 | 26,503 | 5 | 484 |
| `RE-001-node115-consuming-tree-pads/harness` | case:oracle | 213 | 2,380 | 1 | 45 |
| `RE-008-node115-artifact-map-readers/harness` | case:u10 | 244 | 24,050 | 16 | 414 |
| `RE-008-node115-artifact-map-readers/harness` | case:u6 | 240 | 23,660 | 9 | 306 |
| `RE-001-i3912-outcome-deploy-clone/probe` | case:RE-001-i3912-outcome-deploy-clone-units/vote_clones_probe-u2 | 212 | 3,787 | 2 | 362 |
| `RE-004-node115-spot-token-class-check/harness` | case:main-u2 | 218 | 2,001 | 5 | 266 |
| `RE-006-node115-book-links-relink/harness` | case:book | 228 | 2,093 | 4 | 182 |
| `RE-001-node115-l1map-json-readers/harness` | case:main | 272 | 3,859 | 3 | 287 |
| `RE-008-node115-mempool-reclassify/harness` | case:collect | 226 | 2,214 | 3 | 67 |
| `RE-007-node115-margin-table-ids-action/harness` | case:main | 230 | 2,453 | 3 | 243 |
| `RE-002-node115-abci-row-jobs/harness` | case:main-u4 | 280 | 2,873 | 0 | 0 |
| `RE-012-node115-state-value-reads/harness` | case:main | 254 | 2,082 | 1 | 28 |
| `RE-002-node115-json-record-writers/harness` | case:mixed-u16 | 304 | 2,539 | 12 | 63 |
| `RE-007-node115-spot-uncovered-orders/harness` | case:main | 231 | 2,081 | 0 | 0 |
| `RE-001-node115-exchange-row-collectors/harness` | case:main | 222 | 2,076 | 4 | 130 |
| `RE-005-node115-vote-action-clone-two-units/harness` | case:two | 211 | 3,767 | 1 | 97 |
| `RE-002-node115-pair-readers-value-unit/harness` | case:five | 41 | 26,332 | 2 | 64 |
| `RE-002-node115-rayon-user-rows/harness` | case:fold | 249 | 3,317 | 3 | 127 |
| `RE-001-node115-exchange-batch-collectors/harness` | case:main | 221 | 1,990 | 4 | 132 |
| `RE-001-node115-consuming-tree-pads/harness` | case:checked | 214 | 2,275 | 0 | 0 |
| `RE-002-i11389-rayon-for-each-helpers/harness` | case:passes | 235 | 2,688 | 1 | 9 |
| `RE-002-node115-btree-bulk-layouts/harness` | case:main-u8 | 223 | 4,639 | 2 | 218 |
| `RE-002-node115-rayon-collect-joins/harness` | case:helpers | 237 | 3,044 | 3 | 111 |
| `RE-010-node115-abstraction-perp-order/harness` | case:main-u16 | 235 | 2,195 | 1 | 93 |
| `RE-002-node115-ring-row-collectors/harness` | case:one-u64_vu64-u4 | 213 | 2,118 | 2 | 162 |
| `RE-001-node115-alt-l1map-rows` | case:RE-001-node115-alt-l1map-rows-units/l1map-rows-probe-u8 | 216 | 5,512 | 0 | 0 |
| `RE-005-node115-seqmap-oid-visitors/harness` | case:main | 260 | 47,074 | 2 | 138 |
| `RE-001-node115-second-band-removal-set/harness` | case:main | 254 | 4,153 | 1 | 137 |
| `RE-005-node115-set-bole-pretty-json/harness` | case:main | 324 | 3,117 | 0 | 0 |
| `RE-001-node115-fixed-bytes-readers/harness` | case:RE-001-node115-fixed-bytes-readers-units/stream-u2 | 97 | 2,247 | 0 | 0 |
| `RE-010-node115-exchange-state-clones/harness` | case:maps | 215 | 2,181 | 0 | 0 |
| `RE-007-node115-question-duplicate-check/harness` | case:main-u7 | 225 | 2,275 | 2 | 34 |
| `RE-002-node115-p07-mempool-address-txs/harness` | case:u6 | 256 | 8,309 | 1 | 95 |
| `RE-008-node115-consensus-shared-lock-arcs/harness` | case:arc | 231 | 2,080 | 1 | 77 |
| `RE-012-node115-counted-write-map-collect/harness` | case:main | 247 | 2,224 | 1 | 89 |
| `RE-011-node115-evm-query-pair/harness` | case:main | 225 | 2,055 | 5 | 96 |
| `RE-012-node115-node-state-reads/harness` | case:main | 262 | 2,070 | 0 | 0 |
| `RE-008-node115-withdrawal-queue-split-off/harness` | case:main | 228 | 2,084 | 3 | 168 |
| `RE-010-node115-exchange-state-clones/harness` | case:main-u4 | 217 | 6,178 | 0 | 0 |
| `RE-002-node115-deque-collect-rows/harness` | case:main | 219 | 2,216 | 2 | 78 |
| `RE-006-i3915-spot-side-record/harness` | case:main | 26 | 1,423 | 0 | 0 |
| `RE-007-node115-hip3-order-check-wire-id/probe` | case:main | 32 | 1,181 | 0 | 0 |
| `RE-010-i3919-outcome-deployer-serialize/probe` | case:RE-010-i3919-outcome-deployer-serialize-units/deployer_ser-u12 | 286 | 2,329 | 3 | 8 |
| `RE-002-node115-json-entry-rows/harness` | case:pretty-u4 | 273 | 2,313 | 0 | 0 |
| `RE-008-node115-consensus-row-collects/harness` | case:main-u8 | 243 | 2,443 | 0 | 0 |
| `RE-002-node115-timeout-verify-folders/harness` | case:main-u7 | 283 | 2,821 | 3 | 44 |
| `RE-004-node115-spot-deployer-check-2/harness` | case:box | 218 | 1,978 | 3 | 135 |
| `RE-002-node115-outcome-template-json/harness` | case:table | 42 | 1,677 | 2 | 24 |
| `RE-004-node115-spot-deployer-check/harness` | case:main-u2 | 218 | 1,979 | 1 | 38 |
| `RE-010-node115-abstraction-perp-counted/harness` | case:main-u7 | 231 | 2,323 | 1 | 93 |
| `RE-008-node115-consensus-timeout-rows/harness` | case:main-u16 | 231 | 2,312 | 0 | 0 |
| `RE-001-node115-l1map-rate-payload/harness` | case:main | 254 | 2,698 | 1 | 21 |
| `RE-012-node115-user-query-reads/harness` | case:main | 258 | 2,408 | 1 | 85 |
| `RE-012-node115-agy-infoapi-batch3/harness` | case:main | 252 | 2,092 | 0 | 0 |
| `RE-002-node115-token-text-pair-content/harness` | case:main | 59 | 1,713 | 0 | 0 |
| `RE-008-i3916-indexed-node-metadata` | case:RE-008-i3916-indexed-node-metadata-units/indexed_node_metadata-u6 | 58 | 3,013 | 2 | 40 |
| `RE-006-node115-book-links-relink/harness` | case:main | 239 | 2,134 | 0 | 0 |
| `RE-007-node115-account-mode-wrappers/harness` | case:main-u16 | 228 | 2,001 | 0 | 0 |
| `RE-009-i3923-signer-remap-collectors-115/harness` | case:second | 24 | 1,391 | 1 | 77 |
| `RE-002-node115-ring-owned-row-collectors/harness` | case:map-u32_vu64-rows-keys-u2 | 211 | 1,995 | 0 | 0 |
| `RE-002-node115-timeout-verify-jobs/harness` | case:main-u4 | 280 | 2,797 | 0 | 0 |
| `RE-002-node115-rayon-user-rows/harness` | case:helpers | 242 | 2,946 | 0 | 0 |
| `RE-009-node115-spot-user-state-json-copy/harness` | case:main | 313 | 2,488 | 1 | 73 |
| `RE-002-node115-outcome-template-json/harness` | case:sides | 40 | 1,462 | 0 | 0 |
| `RE-005-node115-delayed-action-rmp-writers/harness` | case:main | 295 | 2,397 | 0 | 0 |
| `RE-001-i3924-kind-lists-l1map-extend/harness` | case:main | 26 | 1,168 | 0 | 0 |
| `RE-010-node115-exchange-ring-clones/harness` | case:book | 222 | 7,083 | 0 | 0 |
| `RE-007-node115-collateral-move/harness` | case:main | 228 | 2,004 | 3 | 125 |
| `RE-010-node115-exchange-median-and-any/harness` | case:main | 233 | 2,029 | 0 | 0 |
| `RE-010-node115-gov-propose-handlers/harness` | case:main-u2 | 220 | 2,147 | 1 | 27 |
| `RE-004-node115-address-link/harness` | case:main | 238 | 2,205 | 0 | 0 |
| `RE-009-i3923-signer-remap-collectors-115/harness` | case:first | 24 | 1,426 | 1 | 77 |
| `RE-002-node115-ring-row-collectors/harness` | case:one-a20_bt-caps-rows-u3 | 212 | 2,087 | 2 | 74 |
| `RE-004-node115-perp-running-twap-record/harness` | case:main-u3 | 216 | 1,972 | 2 | 64 |

A range that several harnesses give is counted once, for the first. [summary.json](summary.json) has the bytes per owner.

**Placed cells are not a link of our objects.** A jump-table cell is `function + case offset - table`. The case offsets
are compiled. The function address is that of its registered window, and the table address is read from the `lea` of
the node function. The 173,832 bytes of jump tables therefore show equal case offsets, cell count and cell order, not
equal placement. The registry counts them as raw-equal, like the switch tables already on main
(owner decision of 2026-12-17 in #3929). `source_kind` names the placement, and `records.tsv` keeps the case offsets.

An earlier draft of this packet held 12,300 exception tables (561,684 B).
[elf-layout-data w1](../RE-002-i11364-elf-layout-data-w1-lsda/README.md) registered all but 128 of them first, so the
draft was dropped and only ranges that no other shard covers are taken here.

Harnesses are added in waves with `register.py --add`; `--all` takes the results of every harness again.

## Method

[harnesses.tsv](harnesses.tsv) lists existing harness crates of this repository, and single `.rs` files of its packets that
need only the standard library. No build uses the registry. Some of the committed `Cargo.lock` files name it: such a harness is
built in a scratch copy of its work item, where every registry crate is patched to the vendored copy of the same version (below
`src/`, else in a work item), and the lock file is made again offline. That file must name no source and no version that the
committed one lacks, with two exceptions: cc 1.14.0 stands in for 1.15.0 and libc 0.2.191 for 0.2.192. They are the vendored
releases just before, so such a build is not the one of the committed lock file. Every record is compared with the node all the same.
The committed files are not changed. That a vendored copy equals the published crate is not checked here. A single file is compiled by `rustc` alone with
`opt-level=3`, `overflow-checks` and the listed codegen units: with ThinLTO if it has a `main`, else as a library object.
These flags are the same for every file and need not be those of its packet.
Its last column is the build: `UNITS[@FEATURE,...]`, where `-` keeps the units of the profile and `no-default` turns the default
features off; `PACKAGE=N` sets the units of one package. These are builds that the packet of the harness names, or its documented features at other unit counts.
`case:NAME` is a build that the `cases.json` of the work item describes (`case:ITEM/NAME`: of another work item), with its
features, unit counts and compiler flags; only the final crate keeps its objects.
[rebuild.py](rebuild.py) builds each one twice, each time with a new empty `CARGO_HOME` and target directory, and requires
the same object digests ([builds.tsv](builds.tsv)). All builds go through the link `/tmp/node115-elf-data-core`, because
cargo hashes the checkout path into crate names and rustc orders codegen units by name.

[match.py](match.py) binds a compiled function to a registered window by its code only: same extent, equal bytes outside
relocation fields (at least eight), only relaxations that the psABI allows, and every direct call or jump field
(`E8`/`E9`) of the node reaching an FDE start, the PLT or the function itself. Its data is compared afterwards:

- **exception table**: at the address in the node's FDE. Tables with a type entry that names a symbol are left out.
- **jump tables**: a complete input section whose cells are all `R_X86_64_PC32` against the function. It can hold
  several tables; each starts where the function takes its address.
- **mergeable entry**: the referenced entry only, because the linker merges and moves entries.
- **data section**: the complete input section. Each pointer word must be an `R_X86_64_RELATIVE` slot of the node. Its
  target must be a function with equal code outside relocation fields, or a data section that is equal in the same way.

## Limits

- Several functions can have the same code and data. The data is right for each, but the binding does not tell which
  source instance the node had.
- A literal or data section can have more than one user. Its owner here is the function through which it was found.
- Pointer targets that are functions are compared by code outside relocation fields, not by name.
- `native-libraries` rows come from C objects that the build scripts of vendored crates compile with the system GCC
  (13.3.0-6ubuntu2~24.04.1). They depend on that compiler, not only on rustc.
- Alignment gaps are not registered.
- Data of first-party storage functions is left to the packets of that component.

## Reproduce

```sh
p=research/work-items/RE-003-node115-elf-data-core-dec24-w1
python3 -B $p/verify.py --self-test            # no compiler needed
python3 -B $p/verify.py --self-test --rebuild  # builds every harness twice
python3 -m unittest tests.test_elf_data_core_dec24_w1_115 -v
```

[offline.log](offline.log) has the output of `rebuild.py` for every harness (two clean builds each), and then of
`verify.py --self-test --built`, which compares every record with those build results without compiling again.
For 15 harnesses the matching was repeated later on the kept objects of those two equal builds (`rebuild.py --match`).

An earlier version of this packet said that the two builds of `RE-001-node115-state-json-readers/harness` differ. That was
wrong. The two builds ran in different target directories, and jemalloc's C objects name the directory in
`.debug_line_str`, whose strings the assembler orders by content. All Rust objects and all other sections are equal. The
object digests now cover every section except `.debug_*` and its relocations.

The same version recorded the case offsets of 25 sections with several jump tables relative to the section start. Each
cell is relative to its own table. The registered bytes were right; the records now list every table with its start,
and `verify.py` compares the starts with the `lea` targets of the node function.
