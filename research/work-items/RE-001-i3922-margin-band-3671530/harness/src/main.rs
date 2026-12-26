//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x3671530..0x3671719` (`489 B`, FDE index `52830`, FDE VA `0xdfdddc`,
//! `CIE 0xca6ed8`, `LSDA = None`, filed under #3922).
//!
//! For an indexed asset the function computes `1 / max_leverage` of the first
//! tier in the asset's margin table, raises it to a floor supplied by the
//! caller, and optionally returns a quarter of that plus a per-kind allowance.
//!
//! All names are descriptive placeholders grounded in observed layouts,
//! constants and call edges, not recovered identifiers.

#![forbid(unsafe_code)]
use ext::{AssetMeta, AssetRow};

/// Assets are looked up by index modulo this constant.
pub const INDEX_MODULUS: u64 = 10_000;
/// Leverage used when the margin table has no tier.
pub const DEFAULT_LEVERAGE: f64 = 3.0;
/// Fraction used when the asset row does not exist.
pub const UNKNOWN_ASSET_FRACTION: f64 = 0.05;
pub const SCALE: f64 = 0.25;
pub const THIRD_KIND_ALLOWANCE: f64 = 0.03;

/// Error with a two-byte tag and a `0x70`-byte extent. Only `UnknownAsset`
/// (`0x64`, asset index at `+0x08`) is observed here. The other variants are
/// stand-ins that give the type its size and a non-trivial destructor.
#[repr(u16)]
pub enum NodeError {
    Text(String) = 0,
    Texts(Vec<String>) = 1,
    Boxed(Box<dyn std::error::Error>) = 2,
    Nested(String, Box<NodeError>) = 3,
    Wide([u64; 13]) = 4,
    UnknownAsset(u64) = 0x64,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    First,
    Second,
    Third,
}

/// One-byte tag at `+0x00`, index at `+0x08`.
#[repr(u8)]
pub enum AssetId {
    Other(u64) = 0,
    Indexed(u64) = 1,
}

/// Caller-owned block; only the `f64` at `+0x08` is read.
#[repr(C)]
pub struct BandConfig {
    pub head: u64,
    pub floor: f64,
}

fn asset_row(meta: &AssetMeta, asset: u64) -> Result<&AssetRow, NodeError> {
    meta.rows
        .get((asset % INDEX_MODULUS) as usize)
        .ok_or_else(|| NodeError::UnknownAsset(asset))
}

fn first_tier_leverage(meta: &AssetMeta, row: &AssetRow) -> f64 {
    meta.margin_view(row.margin_table)
        .tiers
        .first()
        .map_or(DEFAULT_LEVERAGE, |(_, tier)| f64::from(tier.max_leverage))
}

fn margin_fraction(meta: &AssetMeta, asset: u64) -> f64 {
    let Ok(row) = asset_row(meta, asset) else {
        return UNKNOWN_ASSET_FRACTION;
    };
    1.0 / first_tier_leverage(meta, row)
}

/// Reconstructed target (`0x3671530`): `edi` kind, `rsi` asset id, `rdx`
/// metadata, `rcx` configuration, `r8d` scale flag; result in `xmm0`.
#[inline(never)]
pub fn margin_band(
    kind: Kind,
    asset: &AssetId,
    meta: &AssetMeta,
    config: &BandConfig,
    scaled: bool,
) -> f64 {
    let fraction = match asset {
        AssetId::Indexed(index) => margin_fraction(meta, *index),
        AssetId::Other(_) => 0.0,
    };
    let band = config.floor.max(fraction);
    if scaled {
        let allowance = if kind == Kind::Third { THIRD_KIND_ALLOWANCE } else { 0.0 };
        SCALE * band + allowance
    } else {
        band
    }
}

type MarginBand = fn(Kind, &AssetId, &AssetMeta, &BandConfig, bool) -> f64;

fn main() {
    use core::hint::black_box;
    // The target is called across crates through a GOT slot. Calling through an
    // opaque pointer likewise keeps the argument registers unchanged.
    let target: MarginBand = black_box(margin_band);
    let meta = black_box(AssetMeta { rows: Vec::new(), tables: Vec::new() });
    let config = black_box(BandConfig { head: 0, floor: 0.1 });
    for asset in [AssetId::Indexed(3), AssetId::Other(3)] {
        println!("{}", target(black_box(Kind::Third), &black_box(asset), &meta, &config, true));
    }
    // Second user of the error destructor, which keeps it out of line.
    drop(black_box(vec![
        NodeError::Text(String::new()),
        NodeError::Texts(Vec::new()),
        NodeError::Boxed("error".into()),
        NodeError::Nested(String::new(), Box::new(NodeError::Wide([0; 13]))),
    ]));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use ext::{KeyedMap, MarginTier, MarginView, Tiers};
    use std::collections::{BTreeMap, VecDeque};

    fn tier(max_leverage: u8) -> MarginTier {
        MarginTier { words: [0; 3], max_leverage }
    }

    fn tree(tiers: &[(u64, u8)]) -> Tiers {
        KeyedMap::Tree(tiers.iter().map(|&(k, l)| (k, tier(l))).collect::<BTreeMap<_, _>>())
    }

    fn ring(tiers: &[(u64, u8)]) -> Tiers {
        KeyedMap::Ring(tiers.iter().map(|&(k, l)| (k, tier(l))).collect::<VecDeque<_>>())
    }

    /// One asset row per table, in order.
    fn meta(tables: Vec<Tiers>) -> AssetMeta {
        let rows = (0..tables.len() as u32)
            .map(|margin_table| AssetRow { words: [0; 3], margin_table })
            .collect();
        AssetMeta { rows, tables }
    }

    fn plain(meta: &AssetMeta, asset: u64, floor: f64) -> f64 {
        let config = BandConfig { head: 0, floor };
        margin_band(Kind::First, &AssetId::Indexed(asset), meta, &config, false)
    }

    #[test]
    fn layout_invariants_match_node115() {
        assert_eq!(size_of::<NodeError>(), 0x70);
        assert_eq!((size_of::<AssetId>(), size_of::<Kind>()), (0x10, 1));
        assert_eq!((size_of::<AssetRow>(), offset_of!(AssetRow, margin_table)), (0x20, 0x18));
        assert_eq!((size_of::<MarginTier>(), offset_of!(MarginTier, max_leverage)), (0x20, 0x18));
        assert_eq!((size_of::<(u64, MarginTier)>(), size_of::<Tiers>()), (0x28, 0x20));
        assert_eq!((size_of::<MarginView>(), offset_of!(MarginView, tiers)), (0x20, 0x10));
        assert_eq!(offset_of!(BandConfig, floor), 8);
    }

    #[test]
    fn first_tier_sets_the_fraction_in_both_representations() {
        let meta = meta(vec![tree(&[(9, 4), (0, 20)]), ring(&[(0, 50), (9, 4)]), tree(&[]), ring(&[])]);
        assert_eq!(plain(&meta, 0, 0.0), 1.0 / 20.0);
        assert_eq!(plain(&meta, 1, 0.0), 1.0 / 50.0);
        assert_eq!(plain(&meta, 2, 0.0), 1.0 / 3.0);
        assert_eq!(plain(&meta, 3, 0.0), 1.0 / 3.0);
    }

    #[test]
    fn deep_tree_uses_the_smallest_key() {
        let tiers: Vec<(u64, u8)> = (0..200).rev().map(|k| (k, 200 - k as u8)).collect();
        assert_eq!(plain(&meta(vec![tree(&tiers)]), 0, 0.0), 1.0 / 200.0);
    }

    #[test]
    fn index_is_reduced_and_missing_rows_use_the_fallback() {
        let meta = meta(vec![ring(&[(0, 10)])]);
        assert_eq!(plain(&meta, 30_000, 0.0), 0.1);
        assert_eq!(plain(&meta, 1, 0.0), 0.05);
        assert_eq!(plain(&meta, 10_001, 0.0), 0.05);
    }

    #[test]
    fn floor_scale_and_kind_allowance() {
        let meta = meta(vec![ring(&[(0, 10)])]);
        let indexed = AssetId::Indexed(0);
        let band = |kind, asset: &AssetId, floor, scaled| {
            margin_band(kind, asset, &meta, &BandConfig { head: 0, floor }, scaled)
        };
        assert_eq!(band(Kind::Third, &indexed, 0.2, false), 0.2);
        assert_eq!(band(Kind::First, &indexed, 0.2, true), 0.25 * 0.2);
        assert_eq!(band(Kind::Second, &indexed, 0.0, true), 0.25 * 0.1);
        assert_eq!(band(Kind::Third, &indexed, 0.0, true), 0.25 * 0.1 + 0.03);
        assert_eq!(band(Kind::Third, &AssetId::Other(0), 0.0, true), 0.03);
        assert_eq!(band(Kind::First, &indexed, f64::NAN, false), 0.1);
        assert_eq!(band(Kind::First, &AssetId::Other(0), -1.0, false), 0.0);
    }

    #[test]
    fn unknown_asset_error_has_the_observed_tag_and_payload() {
        let error = asset_row(&meta(vec![]), 12_345).err();
        assert!(matches!(error, Some(NodeError::UnknownAsset(12_345))));
    }
}
