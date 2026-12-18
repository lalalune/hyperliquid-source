//! Writers of the perp asset record (PerpAssetInfo) of node #115.
#![forbid(unsafe_code)]
use serde::Serialize;

#[derive(Serialize)] pub struct PerpCoin(pub String);
pub use votes::{MarginMode, MarginTableId};
/// Types of the governance votes that register perp assets.
pub mod votes {
    use serde::Serialize;
    use std::num::NonZeroU32;
    #[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct MarginTableId(pub NonZeroU32);
    #[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)] #[serde(rename_all = "camelCase")] pub enum MarginMode { #[default] Normal, NoCross, StrictIsolated }
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")] pub struct PerpAssetInfo {
    pub sz_decimals: u8,
    pub name: PerpCoin,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}


/// Index of the perp dex.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Pdi(pub usize);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Token(pub u64);
#[derive(Serialize)] pub struct TokenName(pub String);
#[derive(Serialize, Clone, Copy)] pub struct Ntl(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Usd(pub u64);
#[derive(Serialize, Clone)] pub struct MarginTier { pub lower_bound: Usd, pub max_leverage: std::num::NonZeroU8, pub maintenance_deduction: Usd }
#[derive(Serialize)] pub struct MarginTableSerde { pub description: String, pub margin_tiers: Vec<MarginTier>, pub collateral_token: Token }
#[derive(Serialize, Clone)] #[serde(into = "MarginTableSerde")] pub struct MarginTable { pub description: String, pub margin_tiers: base_l1map::L1Map<Usd, MarginTier>, pub collateral_token: Token }
impl From<MarginTable> for MarginTableSerde {
    fn from(t: MarginTable) -> Self {
        MarginTableSerde { description: t.description, margin_tiers: t.margin_tiers.into_iter().map(|(_, v)| v).collect(), collateral_token: t.collateral_token }
    }
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")] pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pdi: Pdi,
    pub margin_table_id_to_margin_table: base_l1map::L1Map<MarginTableId, MarginTable>,
    pub collateral_token: Token,
    pub collateral_token_name: TokenName,
}

#[inline(never)]
pub fn write_all<T: Serialize>(v: &T, w: &mut Vec<u8>) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = std::hint::black_box(v.serialize(&mut s));
    std::hint::black_box(s.into_inner());
    let _ = std::hint::black_box(serde_json::to_writer(w, v));
}
pub fn assets() -> Vec<PerpAssetInfo> { std::hint::black_box(Vec::new()) }
pub fn metas() -> Vec<PerpMeta> { std::hint::black_box(Vec::new()) }
pub fn modes() -> std::collections::BTreeMap<u32, MarginMode> { std::hint::black_box(Default::default()) }
pub fn exercise_all(_: &[u8]) {
    let mut w = Vec::new();
    let a = assets();
    for t in &a { write_all(t, &mut w); }
    write_all(&a, &mut w);
    write_all(&modes(), &mut w);
    let ms = metas();
    for m in &ms { write_all(m, &mut w); }
    write_all(&ms, &mut w);
    std::hint::black_box(w);
}
