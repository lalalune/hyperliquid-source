# RE-003 #3929 · Unwind records of registered functions, from offline builds

- **Component**: whole-ELF data coverage (`.eh_frame`). Every window has the owner of its function's `.text` window
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which `.eh_frame` records of registered functions, not yet covered by the
  [unwind data windows](../RE-002-node115-unwind-data-windows/README.md) of #11364, do the builds of
  [packet w1](../RE-003-node115-elf-data-core-dec24-w1/README.md) give?
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; profile of each harness
- **Static only**: the node is parsed. Harness crates are compiled, never linked or run.
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

2,610 FDEs in 2,027 windows, 208,268 bytes; 85,184 bytes belong to first-party functions.
2,039 of the functions have an exception table.

**29,036 of these bytes are computed link fields, not compiled content**; 179,232 are compiled. The windows have
`relocations: null`, so the catalogue counts both as raw-equal, as it does for the #11364 windows (same `source_kind`).

| Harness (index in w1) | FDEs | Bytes |
|---|---:|---:|
| `RE-010-alt-action-serializers/harness` (3) | 17 | 1,296 |
| `RE-008-alt-token-info-decoders/harness` (5) | 103 | 7,248 |
| `RE-001-node115-bytes-visit-seq-perpmeta/harness` (13) | 14 | 1,044 |
| `RE-008-alt-state-type-decoders/harness/state` (17) | 1 | 80 |
| `RE-001-node115-state-rmp-readers/harness` (20) | 13 | 980 |
| `RE-010-alt-action-deserializers/harness` (22) | 1 | 320 |
| `RE-008-alt-userdata-reader-p02/harness` (25) | 6 | 444 |
| `RE-008-node115-p02-px-level-pairs/harness` (27) | 11 | 732 |
| `RE-008-node115-container-instances/harness` (28) | 10 | 736 |
| `RE-001-node115-l1map-hinted-rows/harness` (29) | 37 | 3,108 |
| `RE-002-node115-contract-address-overlay-reader/harness` (30) | 1 | 84 |
| `RE-001-i3928-heartbeat-jailing-config-decode/harness` (31) | 3 | 172 |
| `RE-008-node115-serde-json-newtype-variant/harness` (35) | 2 | 184 |
| `RE-015-node115-info-api-identity-batch-11/harness` (45) | 10 | 596 |
| `RE-002-node115-serde-family-b/harness 16@second,content` (46) | 480 | 37,616 |
| `RE-010-alt-action-serializers/harness 3@separate-unit,inline-maps` (47) | 51 | 8,824 |
| `RE-002-node115-serde-family-b/harness 16@rmp,content` (48) | 70 | 5,528 |
| `RE-010-alt-action-serializers/harness 7@inline-maps` (49) | 88 | 8,784 |
| `RE-002-node115-elf-json-struct-readers -@second` (50) | 23 | 1,932 |
| `RE-002-node115-deps-wave-alloy-serde 8@pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped` (51) | 24 | 1,680 |
| `RE-002-node115-deps-wave-tasks 1@blocks` (52) | 48 | 2,852 |
| `RE-010-alt-action-serializers/harness 4@inline-maps` (53) | 45 | 3,416 |
| `RE-010-alt-trading-state-json-decoders/harness -@alt_trading_json_decode/second` (54) | 8 | 672 |
| `RE-002-node115-serde-family-b/harness 16@json,content` (55) | 12 | 976 |
| `RE-010-alt-action-serializers/harness 4@separate-unit` (56) | 21 | 1,488 |
| `RE-010-i3919-exchange-state-readers/harness 10@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo` (57) | 91 | 7,524 |
| `RE-010-i3919-exchange-state-readers/harness 16@no-default,rmp,json,book,exchange,fam_a_decode/sizes,second,walk-hi` (58) | 82 | 6,564 |
| `RE-008-alt-state-type-decoders/harness/state -@json,vote-rows` (59) | 20 | 1,588 |
| `RE-008-alt-state-type-decoders/harness/state -@full` (60) | 8 | 672 |
| `RE-008-alt-state-type-decoders/harness/state -@json,io-drop-value` (61) | 7 | 616 |
| `RE-002-node115-deps-wave-tasks 1@tokio=2` (62) | 141 | 10,476 |
| `RE-010-i3919-exchange-state-readers/harness 3@no-default,rmp,book,exchange,fam_a_decode/sizes,walk-hi,plain` (63) | 70 | 5,476 |
| `RE-001-node115-foundation-small-map-json-wave4 4@drop_by_reference` (64) | 37 | 2,812 |
| `RE-002-node115-deps-wave-tasks 1@blocks,tokio=16` (65) | 34 | 3,032 |
| `RE-010-node115-signature-tracker-json/harness -@second` (66) | 30 | 2,392 |
| `RE-010-alt-action-deserializers/harness 4` (67) | 31 | 2,220 |
| `RE-010-i3919-exchange-state-readers/harness 6@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo,plain` (68) | 36 | 2,728 |
| `RE-002-node115-vendored-p16-json-readers -@second` (69) | 9 | 692 |
| `RE-010-alt-action-serializers/harness 6` (71) | 5 | 384 |
| `RE-010-alt-action-deserializers/harness 5` (72) | 16 | 1,240 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness -@value-drops` (73) | 8 | 672 |
| `RE-002-node115-alloc-p03-unit-splits 2` (74) | 10 | 820 |
| `RE-002-node115-trading-state-encoders/harness 24` (75) | 32 | 2,596 |
| `RE-002-node115-trading-state-encoders/harness 10` (76) | 24 | 1,880 |
| `RE-002-node115-alloc-p03-next-layouts 16@kv` (77) | 14 | 1,176 |
| `RE-002-node115-rayon-bridge-jobs 4` (78) | 12 | 1,032 |
| `RE-001-i3926-str-u64-dedup-by/probe.rs 16` (79) | 31 | 1,596 |
| `RE-001-node115-p08-small-drops/probe/main.rs 16` (81) | 8 | 556 |
| `RE-001-node115-trailing-retracement-debug/i17price.rs 16` (82) | 25 | 1,464 |
| `RE-009-node115-abci-round-outcome-map/probe/outcomes.rs 16` (83) | 10 | 972 |
| `RE-002-i3929-rust-core-drop-layouts/drops.rs 16` (84) | 10 | 772 |
| `RE-009-node115-abci-history-split-off/probe/round.rs 16` (86) | 5 | 520 |
| `RE-001-node115-market-quantity-debug/qty.rs 16` (87) | 4 | 224 |
| `RE-008-node115-staking-identity-batch-25/probe.rs 16` (88) | 6 | 284 |
| `RE-008-i3928-l1map-option-vec-row-115/probe.rs 16` (90) | 10 | 580 |
| `RE-001-node115-foundation-seqmap-debug-direct/probe.rs 16` (92) | 8 | 456 |
| `RE-009-node115-abci-round-outcome-map/probe/rounds.rs 16` (93) | 7 | 616 |
| `RE-002-node115-core-debug-partials/probe/main.rs 16` (95) | 1 | 68 |
| `RE-008-staking-row208-3bcbc80/probe.rs 16` (97) | 6 | 312 |
| `RE-008-i3928-l1map-dedup-by-115/probe.rs 16` (98) | 1 | 76 |
| `RE-001-tier-clone-3921d90/lib.rs 16` (99) | 3 | 252 |
| `RE-001-vector-drains-393bb00/state.rs 16` (100) | 4 | 304 |
| `RE-008-node115-l1map-vote-dedup/probe.rs 16` (101) | 4 | 264 |
| `RE-001-nested-clone-3924260/state.rs 16` (102) | 2 | 168 |
| `RE-001-node115-foundation-vecdeque-insert-variants/harness/probe.rs 16` (103) | 4 | 256 |
| `RE-001-node115-first-party-debug-wave1-census/main.rs 16` (104) | 5 | 348 |
| `RE-010-i3919-perp-row-iter/option.rs 16` (105) | 2 | 192 |
| `RE-009-node115-abci-outcome-map-insert/probe/first.rs 16` (106) | 2 | 180 |
| `RE-008-i3928-try-process-collect-115/probe.rs 16` (108) | 3 | 228 |
| `RE-010-i3912-user-outcome-match/outcome.rs 16` (109) | 2 | 320 |
| `RE-010-node115-venue-name-handlers/main.rs 16` (110) | 3 | 252 |
| `RE-007-node115-margin-comparison/probe.rs 16` (111) | 3 | 252 |
| `RE-010-node115-pair-clone-handlers/main.rs 16` (112) | 3 | 252 |
| `RE-010-node115-result-wrap-handlers/main.rs 16` (113) | 6 | 288 |
| `RE-010-i3919-perp-map-unwind/probe.rs 16` (114) | 4 | 240 |
| `RE-010-i3912-vecdeque-debug/main.rs 16` (115) | 4 | 288 |
| `RE-009-node115-abci-outcome-map-conversions/probe/slots.rs 16` (116) | 2 | 208 |
| `RE-010-node115-perp-notional-fold/probe.rs 16` (117) | 2 | 168 |
| `RE-001-i3929-owned-map-row88/probe.rs 16` (118) | 2 | 200 |
| `RE-001-foundation-range-2dbda10/probe.rs 16` (119) | 4 | 256 |
| `RE-006-node115-orderbook-fde-rebuild/lib_jem.rs 16` (120) | 6 | 192 |
| `RE-001-i3929-pair104-second72/probe.rs 1` (122) | 2 | 184 |
| `RE-012-node115-alloc-p02-vec-drops/probe/main.rs 16` (123) | 3 | 156 |
| `RE-001-i3929-row-stride-registers/probe.rs 16` (124) | 2 | 168 |
| `RE-010-node115-gossip-bid-validate/main.rs 16` (125) | 3 | 240 |
| `RE-001-i3906-cache-iterator24/probe.rs 16` (126) | 2 | 164 |
| `RE-002-i11390-sort48-quicksort-drift/src/lib.rs 16` (127) | 3 | 236 |
| `RE-010-i3919-cursor-payload/probe.rs 16` (128) | 3 | 180 |
| `RE-008-i3928-staking-user-state-115/enc.rs 16` (129) | 3 | 228 |
| `RE-001-i3929-vector-count-offsets/probe.rs 16` (130) | 2 | 160 |
| `RE-010-i3919-perp-row-iter/probe.rs 16` (131) | 3 | 224 |
| `RE-009-node115-abci-outcome-map-insert/probe/second.rs 16` (132) | 1 | 84 |
| `RE-001-node115-vote-reset-2db0900/probe.rs 16` (133) | 2 | 136 |
| `RE-001-node115-alloc-vecdeque-insert-offset-variants/harness/probe.rs 16` (134) | 1 | 64 |
| `RE-001-i3929-pair-clone-precondition/probe.rs 16` (135) | 2 | 160 |
| `RE-010-node115-l1map-row224-collect/probe.rs 16` (136) | 2 | 104 |
| `RE-008-node115-l1map-from-iter-batch-26/probe.rs 16` (137) | 2 | 108 |
| `RE-008-node115-block-msg-drop-2df91e0/source/main.rs 1` (138) | 1 | 152 |
| `RE-010-node115-l1map-dedup-row104/probe.rs 16` (140) | 4 | 192 |
| `RE-004-node115-i3908-pair-a/side.rs 16` (144) | 2 | 128 |
| `RE-004-i3908-perp-quantity-fmt/probe.rs 16` (145) | 3 | 168 |
| `RE-004-i3908-assets-token-info-serializers-wave1/token_info_serializers.rs 16` (146) | 3 | 168 |
| `RE-001-node115-residual-map-debug/mapfmt.rs 1` (147) | 3 | 120 |
| `RE-011-i3918-precompile-routing/provider.rs 16` (148) | 2 | 104 |
| `RE-001-i3906-deque-fold-width/probe.rs 16` (149) | 2 | 156 |
| `RE-001-node115-foundation-io-diagnostics/formatters.rs 16` (150) | 3 | 156 |
| `RE-002-node115-rust-core-l1map-struct-drops/probe/main.rs 16` (151) | 1 | 108 |
| `RE-001-ring-clones-38dd950/optional.rs 16` (152) | 2 | 152 |
| `RE-001-i3906-erased-rows/probe.rs 16` (153) | 2 | 120 |
| `RE-001-node115-result-debug-lists/i17res.rs 16` (155) | 2 | 136 |
| `RE-008-node115-agy-consensus-b2/source/config_clone/main.rs 16` (156) | 1 | 84 |
| `RE-008-i3926-action-wire-try-collect-l1map/probe.rs 16` (157) | 1 | 64 |
| `RE-001-node115-snapshot-slice-2315b70/main.rs 16` (158) | 1 | 104 |
| `RE-002-node115-state-tree-writers-c/harness` (159) | 82 | 6,492 |
| `RE-002-node115-base-json-value-readers/harness` (160) | 6 | 504 |
| `RE-002-node115-p11-l4-rmp-field-writers/harness` (161) | 1 | 56 |
| `RE-001-node115-p06-rmp-pair-vec-visitor/probe` (162) | 9 | 844 |
| `RE-009-node115-file-utils` (163) | 8 | 504 |
| `RE-009-node115-abci-collection-state-writers/probe` (164) | 10 | 832 |
| `RE-002-node115-btree-once-wave2-census/harness` (165) | 7 | 472 |
| `RE-002-node115-p07-half-row-map-fold` (166) | 4 | 336 |
| `RE-002-node115-p07-book-user-states/harness` (167) | 6 | 312 |
| `RE-002-node115-vendored-p16-indexmap-retain/harness` (168) | 6 | 460 |
| `RE-001-node115-l1map-rmp-visitors-evm/harness` (169) | 3 | 252 |
| `RE-002-node115-render-children-fold/harness` (170) | 4 | 352 |
| `RE-002-i3920-p01-half-row-fold-plain` (171) | 2 | 168 |
| `RE-001-node115-foundation-tracker-load-paths/harness` (172) | 1 | 84 |
| `RE-004-i3908-p02l-journal-writer/harness` (174) | 5 | 364 |
| `RE-005-node115-wave20-serde-core-census/harness` (175) | 5 | 356 |
| `RE-001-node115-foundation-remove-dir-if-dir` (177) | 1 | 52 |
| `RE-001-node115-lu-boxed-spawn/probe` (178) | 4 | 256 |
| `RE-006-i3915-orderbook-vecdeque-btree-wave6` (180) | 4 | 272 |
| `RE-001-i3906-foundation-core-logic-wave2/harness` (181) | 5 | 224 |
| `RE-001-node115-foundation-boxed-file-reader/probe` (182) | 2 | 136 |
| `RE-009-node115-orderbook-user-order-filter/probe` (183) | 4 | 336 |
| `RE-009-node115-abci-checkpoint-fields/probe` (184) | 4 | 304 |
| `RE-001-i3917-bridge-request-dispatcher/probe` (185) | 1 | 84 |
| `RE-004-node115-address-ntl-totals/harness` (186) | 3 | 232 |
| `RE-010-i3924-action-dispatch-perp-dex-limits-wave3` (187) | 1 | 108 |
| `RE-001-i3925-p01-deposit-shares-narrow2/harness` (188) | 3 | 244 |
| `RE-001-bridge-vote-finish-53758a0/harness` (189) | 2 | 144 |
| `RE-011-i3922-permit-wait/harness` (190) | 1 | 84 |
| `RE-002-node115-l1map-row208-collect` (191) | 3 | 252 |
| `RE-010-node115-nonce-admit-wrapper-identity/probe` (192) | 1 | 76 |
| `RE-001-node115-l1map-json-readers/harness` (194) | 2 | 156 |
| `RE-001-i3917-bridge2-rmp-state-serialize/harness` (195) | 2 | 144 |
| `RE-004-fees-referrer-stage/harness` (196) | 2 | 156 |
| `RE-010-i3919-approve-agent/probe` (197) | 2 | 168 |
| `RE-004-i3908-p02n-history-window/harness` (198) | 2 | 168 |
| `RE-001-i3925-vaults-deposit-core-narrow/harness` (199) | 2 | 104 |
| `RE-002-node115-state-tree-writers-c/harness case:c7` (201) | 52 | 4,508 |
| `RE-008-node115-cstaking-map-readers-first/harness case:main` (202) | 10 | 920 |
| `RE-002-node115-reserve-reader/harness case:two` (203) | 3 | 252 |
| `RE-010-node115-exchange-map-readers/harness case:second` (204) | 33 | 2,416 |
| `RE-002-node115-spot-user-state-readers/harness case:eight` (206) | 3 | 252 |
| `RE-002-node115-p07-mempool-address-txs/harness case:RE-002-node115-p07-consthex-collectors/u9` (207) | 3 | 252 |
| `RE-010-node115-locus-json-readers/harness case:second` (208) | 2 | 200 |
| `RE-008-node115-cstaking-map-readers/harness case:main` (209) | 6 | 516 |
| `RE-006-node115-book-json-readers/state case:first` (212) | 9 | 756 |
| `RE-010-node115-exchange-map-readers/harness case:first` (213) | 2 | 224 |
| `RE-008-node115-artifact-map-readers/harness case:u9a` (214) | 10 | 840 |
| `RE-007-node115-clearinghouse-json-second/harness case:main` (215) | 6 | 420 |
| `RE-002-node115-chain-joins-shared-unit/harness case:main` (216) | 9 | 996 |
| `RE-010-node115-settled-history-json-first/harness case:main-u6` (218) | 11 | 720 |
| `RE-010-node115-exchange-map-readers/harness case:first_json` (219) | 1 | 108 |
| `RE-002-node115-abci-prune-helpers/harness case:main-u6` (220) | 11 | 1,064 |
| `RE-006-i3915-book-json-second-band/state case:main` (221) | 5 | 288 |
| `RE-007-node115-clearinghouse-json-first/harness case:main` (222) | 1 | 88 |
| `RE-002-node115-p07-book-user-states/harness case:u6` (223) | 2 | 168 |
| `RE-007-node115-spot-clearinghouse-json-first/harness case:main` (225) | 1 | 88 |
| `RE-005-node115-vote-msgpack-serializers/json case:RE-005-node115-vote-msgpack-serializers-units/vote_msgpack-u3` (226) | 7 | 804 |
| `RE-005-node115-register-asset-content-json/harness case:main` (227) | 5 | 364 |
| `RE-010-node115-outcome-tracker-json-first/harness case:main` (228) | 2 | 172 |
| `RE-002-node115-rayon-deque-chain/harness case:main-u2` (229) | 4 | 536 |
| `RE-002-node115-rayon-user-rows/harness case:joins` (230) | 5 | 404 |
| `RE-010-node115-exchange-readers/harness case:second` (231) | 2 | 156 |
| `RE-002-node115-p07-mempool-address-txs/harness case:RE-002-node115-p07-consthex-collectors/u5` (232) | 1 | 128 |
| `RE-005-node115-outcome-eq-units/harness case:names` (233) | 4 | 648 |
| `RE-002-node115-vote-tracker-clone-subtree/harness case:harness-u2` (237) | 3 | 252 |
| `RE-002-node115-struct-readers-value-unit/harness case:meta` (238) | 3 | 252 |
| `RE-001-node115-consuming-tree-pads/harness case:oracle` (239) | 1 | 80 |
| `RE-008-node115-artifact-map-readers/harness case:u10` (240) | 3 | 252 |
| `RE-008-node115-artifact-map-readers/harness case:u6` (241) | 3 | 252 |
| `RE-001-i3912-outcome-deploy-clone/probe case:RE-001-i3912-outcome-deploy-clone-units/vote_clones_probe-u2` (242) | 2 | 168 |
| `RE-006-node115-book-links-relink/harness case:book` (244) | 4 | 336 |
| `RE-001-node115-l1map-json-readers/harness case:main` (245) | 3 | 228 |
| `RE-008-node115-mempool-reclassify/harness case:collect` (246) | 3 | 204 |
| `RE-007-node115-margin-table-ids-action/harness case:main` (247) | 3 | 252 |
| `RE-002-node115-json-record-writers/harness case:mixed-u16` (250) | 5 | 396 |
| `RE-001-node115-exchange-row-collectors/harness case:main` (252) | 4 | 304 |
| `RE-005-node115-vote-action-clone-two-units/harness case:two` (253) | 1 | 60 |
| `RE-002-node115-pair-readers-value-unit/harness case:five` (254) | 5 | 344 |
| `RE-002-node115-rayon-user-rows/harness case:fold` (255) | 3 | 280 |
| `RE-001-node115-exchange-batch-collectors/harness case:main` (256) | 4 | 272 |
| `RE-002-i11389-rayon-for-each-helpers/harness case:passes` (258) | 5 | 384 |
| `RE-002-node115-btree-bulk-layouts/harness case:main-u8` (259) | 2 | 168 |
| `RE-002-node115-rayon-collect-joins/harness case:helpers` (260) | 3 | 252 |
| `RE-010-node115-abstraction-perp-order/harness case:main-u16` (261) | 1 | 84 |
| `RE-002-node115-ring-row-collectors/harness case:one-u64_vu64-u4` (262) | 2 | 168 |
| `RE-005-node115-seqmap-oid-visitors/harness case:main` (264) | 2 | 168 |
| `RE-001-node115-second-band-removal-set/harness case:main` (265) | 1 | 84 |
| `RE-007-node115-question-duplicate-check/harness case:main-u7` (269) | 1 | 80 |
| `RE-002-node115-p07-mempool-address-txs/harness case:u6` (270) | 1 | 84 |
| `RE-008-node115-consensus-shared-lock-arcs/harness case:arc` (271) | 2 | 184 |
| `RE-012-node115-counted-write-map-collect/harness case:main` (272) | 1 | 84 |
| `RE-008-node115-withdrawal-queue-split-off/harness case:main` (275) | 1 | 84 |
| `RE-002-node115-deque-collect-rows/harness case:main` (277) | 2 | 164 |
| `RE-006-i3915-spot-side-record/harness case:main` (278) | 3 | 240 |
| `RE-007-node115-hip3-order-check-wire-id/probe case:main` (279) | 3 | 240 |
| `RE-010-i3919-outcome-deployer-serialize/probe case:RE-010-i3919-outcome-deployer-serialize-units/deployer_ser-u12` (280) | 3 | 228 |
| `RE-002-node115-json-entry-rows/harness case:pretty-u4` (281) | 3 | 236 |
| `RE-002-node115-timeout-verify-folders/harness case:main-u7` (283) | 2 | 168 |
| `RE-004-node115-spot-deployer-check-2/harness case:box` (284) | 1 | 72 |
| `RE-002-node115-outcome-template-json/harness case:table` (285) | 1 | 80 |
| `RE-010-node115-abstraction-perp-counted/harness case:main-u7` (287) | 1 | 84 |
| `RE-012-node115-user-query-reads/harness case:main` (290) | 1 | 84 |
| `RE-008-i3916-indexed-node-metadata case:RE-008-i3916-indexed-node-metadata-units/indexed_node_metadata-u6` (293) | 1 | 68 |
| `RE-009-i3923-signer-remap-collectors-115/harness case:second` (296) | 1 | 84 |
| `RE-002-node115-timeout-verify-jobs/harness case:main-u4` (298) | 2 | 160 |
| `RE-002-node115-rayon-user-rows/harness case:helpers` (299) | 2 | 160 |
| `RE-009-node115-spot-user-state-json-copy/harness case:main` (300) | 1 | 80 |
| `RE-002-node115-outcome-template-json/harness case:sides` (301) | 2 | 152 |
| `RE-010-node115-exchange-median-and-any/harness case:main` (306) | 1 | 56 |
| `RE-010-node115-gov-propose-handlers/harness case:main-u2` (307) | 1 | 84 |

A record that several harnesses give is counted once, for the first. [summary.json](summary.json) has the bytes per owner.

## Method

[frames.py](frames.py) reads the objects that w1's `rebuild.py` keeps after two equal clean builds with an empty
`CARGO_HOME`; their digests must be those in w1's `builds.tsv`. No build uses the registry:
w1's README tells how harnesses whose committed `Cargo.lock` names it are built from vendored crates.

A compiled function is bound to a registered window by its code only: same extent, equal bytes outside relocation
fields (at least eight), only psABI relaxations, and every direct `E8`/`E9` field of the node reaching an FDE start, the
PLT or the function itself. Its record is used if the whole unwind record equals the node's: range, frame program with
padding, CIE, personality, and exception table with its type entries. Records that differ, also in padding only, are left out.

The FDE keeps its compiled bytes. Three PC-relative fields, zero in the object, are computed for the place P of the field:

| Field | Value | Address used |
|---|---|---|
| CIE pointer (+4) | P - C | the only node CIE with the content and personality of the compiled CIE |
| pc_begin (+8) | S - P | start of the registered `.text` window |
| LSDA pointer (+17) | L - P | exception table in the node's FDE |

The FDE's own place and L are read from the node, so the LSDA pointer only repeats the node. It is used only if the
compiled table equals the table at L.

[elf-layout-data w3](../RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/README.md) registers the records of every harness in its
default build. Records that it or another shard has are dropped here, so most of these come from builds with other features or
codegen units.

## Limits

- Several functions can have the same code and record. The bytes are right for each, but the binding does not tell which
  source instance the node had.
- The order of the FDEs in `.eh_frame` is taken from the node, not predicted from a link.
- Records of first-party storage and transport functions are left to the packets of those components.

## Reproduce

```sh
p=research/work-items/RE-003-node115-elf-data-core-dec24-w2
python3 -B $p/verify.py --self-test            # no compiler needed
python3 -B $p/verify.py --self-test --rebuild  # builds every harness twice
python3 -m unittest tests.test_elf_data_core_dec24_w2_115 -v
```

[offline.log](offline.log) has the output of `frames.py` and of `verify.py --self-test --built`, which compares every record
with those results without compiling again.
