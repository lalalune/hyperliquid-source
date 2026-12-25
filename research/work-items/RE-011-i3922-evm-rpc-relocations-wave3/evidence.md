# RE-011-i3922-evm-rpc-relocations-wave3

- **Issue:** #3922 (`evm-rpc`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `191` `evm-rpc` windows (`187,587 B` total span)
- **Zero-Peeking Relocations Placed:** `1,018` (`0` mismatches; `3,140` surviving per-instance relocs honestly retained)
- **Placement Breakdown by Pure Rule:** `fam_glob_dat`: `4`, `fam_plt`: `39`, `fam_univ_ge50`: `81`, `glob_dat_sym`: `183`, `non_s7_mono_ge2`: `522`, `plt_sym`: `189`
- **Raw-Equal Gain:** `171,523 B -> 175,579 B` (**`+4,056 B`**, `93.60%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`2` windows (`664 B`)**
- **Held-Out Disjoint Non-S7 Witnesses:** `66` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `17f5a8e38e96239288804e80697c46cb17a29e3451c71f87ba11a1b2f7854a9a`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-evm-rpc` | `117` |
| `fde-twins-component` | `26` |
| `evm-rpc-server-macro` | `10` |
| `evm-rpc-3922-dec24` | `7` |
| `evm-rpc-log-bloom` | `4` |
| `evm-rpc-parse-errors` | `3` |
| `fp-dex-registry` | `3` |
| `evm-rpc-box-factories` | `2` |
| `evm-rpc-json-from-str` | `2` |
| `evm-rpc-method-map` | `2` |
| `evm-rpc-router-callees` | `2` |
| `evm-rpc-simulation-transaction` | `2` |
| `evm-rpc-tokio-timeouts` | `2` |
| `unknown` | `2` |
| `dep-rust-std-cache-db-or-default` | `1` |
| `evm-rpc-i11388-receipt-assembler` | `1` |
| `evm-rpc-i3922-fee-receipt-copy` | `1` |
| `evm-rpc-router-lookup-poll` | `1` |
| `evm-rpc-tcp-connect` | `1` |
| `fp-info-api` | `1` |
| `re-012-i3927-node-runtime-profiled-mutex-wave1` | `1` |
