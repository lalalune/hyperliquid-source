use crate::stand_ins::*;
use serde::Deserialize;
use std::num::*;

#[repr(align(8))]
pub struct Dropped8<const N: usize>(pub [u8; N]);
impl<const N: usize> Drop for Dropped8<N> {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self); }
}

pub struct MapWrap<K, V>(pub small_map::SmallMap<K, V>);
impl<K, V> Default for MapWrap<K, V> {
    fn default() -> Self { Self(small_map::SmallMap::Small(std::collections::VecDeque::new())) }
}

#[derive(Deserialize, Clone, Copy, Default)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    #[default]
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Deserialize, Default)]
pub struct SideMap<T>(pub [T; 2]);

pub mod at_40726e0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct SpotInfo {
        pub tokens: SideMap<New<usize>>,
        #[serde(default)]
        pub deploy_time: Time,
    }
}

pub mod at_3fdff30 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpAssetInfo {
        pub sz_decimals: u8,
        pub name: New<String>,
        pub margin_table_id: New<NonZeroU32>,
        #[serde(default)]
        pub margin_mode: MarginMode,
    }
}

pub mod at_40dbe20 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RawMarginTier {
        pub lower_bound: u64,
        pub max_leverage: New<NonZeroU8>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RawMarginTable {
        pub description: New<New<String>>,
        pub margin_tiers: New<Vec<RawMarginTier>>,
    }
}

pub mod at_4061e10 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct RegisterAssetRequest2 {
        pub coin: New<String>,
        pub sz_decimals: u8,
        pub oracle_px: New<String>,
        pub margin_table_id: New<NonZeroU32>,
        pub margin_mode: MarginMode,
    }
}

crate::capture::readers! {
    at_4061e10::RegisterAssetRequest2;
    at_40726e0::SpotInfo;
    at_3fdff30::PerpAssetInfo;
    at_40dbe20::RawMarginTable;
}
