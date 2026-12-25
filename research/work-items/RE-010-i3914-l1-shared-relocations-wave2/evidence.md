# RE-010-i3914-l1-shared-relocations-wave2

- **Issue:** #3914 (`l1-shared`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `102` registered `l1-shared` windows (`36` template families + `32` symbol-oracle singletons; `153,272 B` total span)
- **Zero-Peeking Relocations Placed:** `579` (`0` mismatches; `1,867` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `non_s4_sym`: `263`, `tmpl_got_glob_dat`: `11`, `tmpl_got_rel_2w`: `252`, `tmpl_plt`: `53`
- **Raw-Equal Gain:** `143,999 B -> 146,282 B` (**`+2,283 B`**, `95.44%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`1` windows (`502 B`)**
- **Held-Out Disjoint Witnesses:** `83` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `66a92bf507ced92557e9e60831a720ccbb437944604423239c8a667f543669b8`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-l1-shared.json` | `37` |
| `harness-rematch-01.json` | `26` |
| `agy-l1shared-batch1.json` | `5` |
| `bridge-p01.json` | `4` |
| `fp-foundation.json` | `4` |
| `l1-shared-3914-dec24.json` | `4` |
| `byte-windows.json` | `3` |
| `dep-rust-alloc-02.json` | `3` |
| `dep-rust-core-02.json` | `3` |
| `state-sequence-writers.json` | `3` |
| `bridge-3917-dec24.json` | `2` |
| `alt-trading-state-json-decoders.json` | `1` |
| `candidate.json` | `1` |
| `dep-vendored-crates-05.json` | `1` |
| `dep-vendored-crates-06.json` | `1` |
| `harness-rematch-03.json` | `1` |
| `l1-shared-address-sort-width.json` | `1` |
| `l1-shared-votes-quorum-5373ab0.json` | `1` |
| `serde-family-b.json` | `1` |
