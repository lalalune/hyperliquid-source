# Provenance and Change List — `z_forks/reth-ethereum-forks`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `reth-ethereum-forks` (`reth` `v2.3.0` / `v2.4.1` era).
- **Upstream license:** `MIT OR Apache-2.0` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT OR Apache-2.0` with zero external crates.io dependencies.
- **Verified `#115` FDE coverage (`1/1`, `1,224/1,224 B`):**
  - `0x5bd51a0..0x5bd5668` (`1,224 B`, relocation-qualified match `node115-zforks-w6-5bd51a0` in `research/work-items/RE-002-i3929-zforks-byte-matches-wave6`): `ChainHardforks::insert` (`src/hardforks/mod.rs:150:20`, `0`-line shift vs upstream).
- **Change list vs upstream `reth v2.3.0 / v2.4.1`:**
  1. Preserves the full Ethereum hardfork enum through `Prague`, `Osaka`, `Bpo1..Bpo5`, and `Amsterdam` (matching the `#115` `ParisCancunPragueOsakaAmsterdam` hardfork set and `0x5bd51a0` vtable/ordering evidence).
  2. Retains `ForkCondition` (`Block`, `TTD`, `Timestamp`, `Never`) with exact 56-byte representation and total ordering (`Block < TTD < Timestamp < Never`).
  3. Retains `ChainHardforks::insert` deduplication by hardfork name and insertion after equal `ForkCondition` entries with a separate name index matching `src/hardforks/mod.rs:150:20` (0-line shift).
  4. Removes upstream workspace/serde/alloy dependency coupling so the crate builds offline with zero external lockfile sources.
