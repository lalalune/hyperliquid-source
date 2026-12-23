# Provenance and Change List — `z_forks/reth-chainspec`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `reth-chainspec` (`reth` `v2.3.0` / `v2.4.1` era).
- **Upstream license:** `MIT OR Apache-2.0` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT OR Apache-2.0`, depending only on the workspace crate `reth-ethereum-forks` (zero external crates.io dependencies).
- **Verified `#115` FDE coverage (`1/1` Location-FDE, `2,645/2,645 B`) plus genesis-header callee (`2,769 B`):**
  - `0x5bccf90..0x5bcd9e5` (`2,645 B`, relocation-qualified match `node115-i11388-reth-chainspec-builder-5bccf90` in `research/work-items/RE-002-i11388-chainspec-builder`): `ChainSpecBuilder::build` (`src/spec.rs:1220:36` `"The genesis is required"`, `src/spec.rs:1222:31` `"The chain is required"`, `-14` lines vs upstream `1234`/`1236`).
  - `0x5bcd9f0..0x5bce4c1` (`2,769 B`, behavioral predicate match `5,184/5,184` rows in `research/work-items/RE-002-node115-i11388-b`): `make_genesis_header(&genesis, &hardforks)` computing Shanghai `withdrawals_root`, Prague `requests_hash`, and Amsterdam `block_access_list_hash` + `slot_number` from `genesis.timestamp >= fork_timestamp`.
- **Change list vs upstream `reth v2.3.0 / v2.4.1`:**
  1. Trims 14 lines above `ChainSpecBuilder::build` in `src/spec.rs` while retaining `"The genesis is required"` (checked first) and `"The chain is required"` panic order and Paris TTD extraction.
  2. Retains the `ParisCancunPragueOsakaAmsterdam` hardfork set and Amsterdam genesis header extensions (`block_access_list_hash = EMPTY_OMMER_ROOT_HASH` `0x1dcc4de8...49347` and `slot_number = Some(0)`).
  3. Removes upstream workspace/alloy/serde dependency coupling so the crate builds offline with zero external lockfile sources.
