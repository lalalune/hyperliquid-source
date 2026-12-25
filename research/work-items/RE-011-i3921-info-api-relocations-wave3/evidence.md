# RE-011-i3921-info-api-relocations-wave3

- **Issue:** #3921 (`info-api`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `124` `info-api` windows (`152,519 B` total span)
- **Zero-Peeking Relocations Placed:** `1,016` (`0` mismatches; `2,169` surviving per-instance relocs honestly retained)
- **Placement Breakdown by Pure Rule:** `fam_plt`: `2`, `fam_univ_ge50`: `5`, `glob_dat_sym`: `78`, `non_s7_mono_ge2`: `801`, `plt_sym`: `130`
- **Raw-Equal Gain:** `140,234 B -> 144,281 B` (**`+4,047 B`**, `94.60%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`0` windows (`0 B`)**
- **Held-Out Disjoint Non-S7 Witnesses:** `33` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `26b08b84e8e027b0a539f4ba800f752e3ea5123dbd926cd49e1f1e68fd6b0bf9`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-info-api` | `78` |
| `re-012-node115-user-query-reads` | `8` |
| `re-012-node115-dex-named-reads` | `7` |
| `info-api-3921-dec24` | `6` |
| `agy-infoapi-profiled-reads-1` | `5` |
| `re-012-node115-state-value-reads` | `4` |
| `fp-dex-registry` | `3` |
| `agy-infoapi-batch3` | `2` |
| `dep-rust-core-02` | `2` |
| `fp-node-runtime` | `2` |
| `dep-rust-alloc-02` | `1` |
| `exchange-3919-dec24` | `1` |
| `fp-info-api-user-rows-query-297acc0` | `1` |
| `info-api-list-entries` | `1` |
| `info-api-spot-deploy-gas-info-2f055b0` | `1` |
| `info-margin-table-view` | `1` |
| `info-vault-summaries-select` | `1` |
