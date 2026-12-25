# RE-010-i3924-action-dispatch-relocations-wave2

- **Issue:** #3924 (`action-dispatch`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `337` registered `action-dispatch` windows (`55` template families + `240` symbol-oracle singletons; `434,853 B` total span)
- **Zero-Peeking Relocations Placed:** `1,523` (`0` mismatches; `2,652` surviving per-instance relocs honestly retained with integer `kind` and `width: 4`)
- **Placement Breakdown by Pure Rule:** `non_s4_sym`: `1,514`, `tmpl_got_glob_dat`: `1`, `tmpl_got_rel_2w`: `3`, `tmpl_plt`: `5`
- **Raw-Equal Gain:** `420,858 B -> 425,716 B` (**`+4,858 B`**, `97.9%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`3` windows (`1,096 B`)**
- **Held-Out Disjoint Witnesses:** `116` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `1eb04fdb19296a4aae0d5c501f5ed057f679232fb91dbead158a646a23ffb8dd`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-action-dispatch.json` | `237` |
| `action-dispatch-p02.json` | `57` |
| `exchange-p01.json` | `10` |
| `byte-windows.json` | `5` |
| `re-010-i3924-action-dispatch-wave1.json` | `5` |
| `dep-rust-alloc-01.json` | `4` |
| `small-deps-p01.json` | `4` |
| `candidate.json` | `2` |
| `dep-rust-alloc-02.json` | `2` |
| `dep-rust-core-02.json` | `2` |
| `fp-action-dispatch-agent-send-asset.json` | `2` |
| `action-dispatch-3924-dec24.json` | `1` |
| `action-dispatch-event-unwind.json` | `1` |
| `assets-p02.json` | `1` |
| `dep-rust-alloc-l1map-values-collect.json` | `1` |
| `dep-vendored-crates-06.json` | `1` |
| `fp-exchange-3919-reassess-fees-par-collect.json` | `1` |
| `re-010-i3924-action-dispatch-wave2.json` | `1` |
