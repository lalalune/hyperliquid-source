# RE-006-i3915-orderbook-relocations-wave2

- **Issue:** #3915 (`orderbook`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `286` registered `orderbook` windows (`136` template families + `98` symbol/ELF singletons; `464,921 B` total span)
- **Zero-Peeking Relocations Placed:** `1,534` (`0` mismatches; `7,074` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `elf_got_dyn`: `112`, `elf_plt`: `73`, `non_s5_sym`: `498`, `tmpl_got_glob_dat`: `107`, `tmpl_got_rel_runtime`: `581`, `tmpl_plt`: `163`
- **Raw-Equal Gain:** `432,731 B -> 438,556 B` (**`+5,825 B`**, `94.33%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`5` windows (`2,485 B`)**
- **Held-Out Disjoint Witnesses:** `268` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `e64db2972385499bba8fa174e5ac983ee8701731883844d35d8ac7153e853e0a`

## Verification & Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-006-i3915-orderbook-relocations-wave2/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_orderbook_i3915_relocations_wave2_115.py
```

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-orderbook.json` | `46` |
| `fp-foundation.json` | `22` |
| `fp-orderbook-p03.json` | `14` |
| `trading-state-encoders.json` | `12` |
| `deps-wave-3929.json` | `11` |
| `assets-p02.json` | `10` |
| `harness-rematch-01.json` | `9` |
| `harness-rematch-05.json` | `9` |
| `small-deps-p01.json` | `9` |
| `state-sequence-writers.json` | `9` |
| `fp-info-api.json` | `7` |
| `bridge-p01.json` | `6` |
| `byte-windows.json` | `6` |
| `dep-vendored-crates-06.json` | `6` |
| `dep-rust-alloc-02.json` | `5` |
| `dep-vendored-crates-05.json` | `5` |
| `alt-trading-state-json-decoders.json` | `4` |
| `orderbook-book-state-u8.json` | `4` |
| `orderbook-user-order-count-dec.json` | `4` |
| `re-006-node115-book-json-readers.json` | `3` |
| `re-006-node115-book-links-exchange-copy.json` | `3` |
| `re-006-node115-book-links-relink.json` | `3` |
| `re-006-node115-twap-removal-event.json` | `3` |
| `dep-rust-core-l1map-row-drops.json` | `2` |
| `exchange-p01.json` | `2` |
| `foundation-map-drop-visit-seq.json` | `2` |
| `fp-foundation-3906-dec24-wave5.json` | `2` |
| `fp-orderbook-book-user-pretty.json` | `2` |
| `fp-orderbook-book-user-tovec.json` | `2` |
| `fp-orderbook-book-user-writers.json` | `2` |
| `fp-p14-retrace-json.json` | `2` |
| `harness-rematch-map-writers.json` | `2` |
| `neighbour-layout-variants.json` | `2` |
| `ob-makers.json` | `2` |
| `open-order-json-writers.json` | `2` |
| `orderbook-order-pretty.json` | `2` |
| `orderbook-userdata-reader-p02.json` | `2` |
| `re-002-node115-p07-book-user-states.json` | `2` |
| `re-002-node115-state-rmp-book-orders.json` | `2` |
| `re-006-node115-book-modify-target.json` | `2` |
| `re-006-node115-order-modify-events.json` | `2` |
| `re006-i3915-spot-side-record.json` | `2` |
| `rust-core-p06-untriggered-order-clone.json` | `2` |
| `serialization-unit-partitions.json` | `2` |
| `state-sequence-writers-b.json` | `2` |
| `abci-p01.json` | `1` |
| `abci-p02.json` | `1` |
| `action-dispatch-p02.json` | `1` |
| `dep-rust-alloc-book-trigger-collect.json` | `1` |
| `dep-rust-core-01.json` | `1` |
| `dex-registry-binseq-visitors.json` | `1` |
| `exchange-outcome-spec-pretty.json` | `1` |
| `fp-action-wire.json` | `1` |
| `fp-foundation-3906-dec24-wave1.json` | `1` |
| `fp-foundation-3906-dec24-wave3.json` | `1` |
| `fp-orderbook-book-price-p15.json` | `1` |
| `fp-orderbook-untriggered-pretty-p15.json` | `1` |
| `fp-p14-encoder-types.json` | `1` |
| `fp-risk.json` | `1` |
| `harness-rematch-03.json` | `1` |
| `json-order-core.json` | `1` |
| `ob-inlinedmaker-priority.json` | `1` |
| `ob-levelcheck.json` | `1` |
| `ob-spotloop.json` | `1` |
| `orderbook-cloid-oc.json` | `1` |
| `orderbook-order-core-clone.json` | `1` |
| `orderbook-p08-side-guard-drop.json` | `1` |
| `orderbook-sz-text-3be4ba0.json` | `1` |
| `re-002-node115-state-tree-writers.json` | `1` |
| `re-004-node115-pretty-rate-records.json` | `1` |
| `re-006-node115-spot-book-refs.json` | `1` |
| `re-007-node115-hip3-order-check-wire-id.json` | `1` |
| `re006-i3915-book-json-second-band.json` | `1` |
| `risk-clearinghouse-pretty.json` | `1` |
| `vendored-crates-p16.json` | `1` |
| `vendored-p05-book-users.json` | `1` |
| `vendored-p18-oid-to-key.json` | `1` |
