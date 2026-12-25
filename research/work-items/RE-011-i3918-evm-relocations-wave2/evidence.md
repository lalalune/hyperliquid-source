# RE-011-i3918-evm-relocations-wave2

- **Issue:** #3918 (`evm`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `153` `evm` windows (`139,571 B` total span)
- **Zero-Peeking Relocations Placed:** `690` (`0` mismatches; `1,665` surviving per-instance relocs honestly retained)
- **Placement Breakdown by Pure Rule:** `glob_dat_sym`: `150`, `non_s7_mono_ge2`: `410`, `plt_sym`: `130`
- **Raw-Equal Gain:** `130,621 B -> 133,347 B` (**`+2,726 B`**, `95.54%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`1` windows (`1,850 B`)**
- **Held-Out Disjoint Non-S7 Witnesses:** `35` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `216850076b34f2213554db0558b176dffa789948ab71882507150eea757db259`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fp-evm` | `32` |
| `dep-revm-lazy-opcodes` | `18` |
| `dep-revm-ruint120` | `12` |
| `dep-revm-optional-cfg` | `10` |
| `storage-p01-rebuilds` | `10` |
| `dep-revm-rand` | `9` |
| `dep-revm-rand-units` | `9` |
| `dep-rust-core-02` | `9` |
| `dep-revm-foldhash-journal` | `6` |
| `dep-rust-alloc-02` | `5` |
| `evm-3918-dec24` | `4` |
| `dep-vendored-crates-06` | `3` |
| `fp-abci` | `3` |
| `re-002-node115-json-record-writers` | `3` |
| `dep-p12-revm-journal-finalize` | `2` |
| `dep-p20-revm-trie` | `2` |
| `dep-revm-host-sstore-2977910` | `2` |
| `dep-revm-load-account-optional` | `2` |
| `fp-constants` | `2` |
| `re-002-i11389-revm-create` | `2` |
| `agy-evm-b1` | `1` |
| `dep-revm-evm-drop-29f0bd0` | `1` |
| `dep-revm-inspect-log` | `1` |
| `dep-revm-tstore` | `1` |
| `evm-i11388-chainspec-builder` | `1` |
| `evm-i3914-chainspec-blob-params` | `1` |
| `fp-storage-3910-dec24-evm-state-commit` | `1` |
| `re-011-node115-evm-slot-store` | `1` |
