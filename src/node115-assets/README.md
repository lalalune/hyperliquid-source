# `node115-assets`

Integrated `assets` component crate for Linux x86-64 Hyperliquid node #115
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Compiled offline with `rustc 1.95.0`, `#![forbid(unsafe_code)]`, and zero
unvendored `crates.io` registry dependencies.

## Scope Coverage (`l1/asset/*`, `l1/qtys/*`, `l1/perp_meta.rs`, `l1/spot_meta.rs`, `l1/wire_qty.rs`)

- **Fixed-point quantity & currency types (`src/qtys.rs`):** `Px`, `Sz`, `Szi`,
  `Ntl`, `Ntli`, `Wei`, `Usdc`, `UsdcSigned`, `MAX_PERP_SZ_DECIMALS`,
  `MAX_SPOT_SZ_DECIMALS`, `POW10_F64`, overflow sinks (`OverflowKind`,
  `OverflowSink`, `NoopOverflowSink`, `RecordingOverflowSink`), and clamped
  float-to-integer scaling (`scale_nonneg_i64_by_f64_clamped`).
- **Wire quantity parsing & formatting (`src/wire_qty.rs`):** decimal wire
  quantity normalization, precision limits, and round-trip checks.
- **Asset & dex identifiers (`src/pdi.rs`):** `Pdi`, `PDI_STRIDE`, `PerpAsset`,
  `SpotAsset`, `Token`, `Side`.
- **Perp & spot metadata (`src/meta.rs`, `src/meta/fixed_tick.rs`, `src/meta/relative.rs`):**
  `PerpMeta`, `PerpAssetMeta`, `PerpNameLookupError`, `SpotMeta`,
  `SpotTokenMeta`, `SpotPairMeta`, `MetaError`, `DeployerFeeShareError`,
  `BUILTIN_MARGIN_TABLE_LIMIT`, `LEGACY_MAINNET_TOKEN_MAX`,
  `MAINNET_CHAIN_TAG`, `MAX_DEPLOYER_TRADING_FEE_SHARE_E5`,
  `is_builtin_margin_table_id`, `update_deployer_trading_fee_share`, fixed-tick
  and relative price rules.
- **Perp admission, categories, grid & notional tiers:** `src/perp_admission.rs`
  (`registry.rs`, `wire.rs`), `src/perp_categories.rs`, `src/perp_grid.rs`,
  `src/perp_notional.rs` (`tier.rs`).
- **Re-exported verified `RE-004` micro-crates:** `node115-decimal96-conversion`,
  `node115-f64-decimal`, `node115-f64-powi-leaf`, `node115-five-significant-digits`,
  `node115-price-list-retain`, `node115-quantity-notification`,
  `node115-quantity-preparation-adapter`, `node115-quantity-source`,
  `node115-signed-scalar`, `node115-spot-price-band`,
  `node115-spot-scalar-conversions`, `node115-three-digit-decimal`,
  `node115-u256-decimal-scale`.

## Offline Verification

All 21 `assets` crates listed in `research/components.json` build and pass
`cargo +1.95.0 test --offline --locked` under an empty `CARGO_HOME` with 0
`crates.io` registry entries in any `Cargo.lock`. See
`research/work-items/RE-004-node115-assets-built-closure/offline.log`.
