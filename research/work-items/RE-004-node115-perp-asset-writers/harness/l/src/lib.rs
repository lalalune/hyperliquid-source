//! Writers of the perp asset record (PerpAssetInfo) of node #115.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::num::NonZeroU32;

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
pub fn modes() -> std::collections::BTreeMap<u32, MarginMode> { std::hint::black_box(Default::default()) }
pub fn exercise_all(_: &[u8]) {
    let mut w = Vec::new();
    let a = assets();
    for t in &a { write_all(t, &mut w); }
    write_all(&a, &mut w);
    write_all(&modes(), &mut w);
    std::hint::black_box(w);
}
