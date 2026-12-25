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

pub mod at_1f28660 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct SpotInfo {
        pub tokens: SideMap<New<usize>>,
        #[serde(default)]
        pub deploy_time: Time,
    }
}

pub mod at_1f14120 {
    use super::*;
    #[derive(Deserialize)]
    pub struct MarginTableSerde {
        pub description: String,
        pub margin_tiers: Read<Vec<[u64; 3]>, 0x1e2c860>,
        #[serde(default)]
        pub collateral_token: New<usize>,
    }
}

pub mod at_1f63990 {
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

pub mod at_1effb60 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpMeta {
        pub universe: Read<Vec<at_1f63990::PerpAssetInfo>, 0x1e39d90>,
        pub pdi: New<usize>,
        pub margin_table_id_to_margin_table: Read<InlineMap<Dropped<71>>, 0x2d69620>,
        pub collateral_token: New<usize>,
        pub collateral_token_name: New<String>,
    }
}

pub mod at_1ecec00 {
    use super::*;
    #[derive(Deserialize)]
    pub struct DeployerState {
        pub at: Time,
        pub ndo: u64,
        pub vnm: String,
        pub a: bool,
        #[serde(default)]
        pub sd: Read<MapWrap<u8, Dropped8<24>>, 0x2d1ce30>,
    }
}

pub mod at_1f3dfb0 {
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
    at_1f3dfb0::RegisterAssetRequest2;
    at_1f28660::SpotInfo;
    at_1f14120::MarginTableSerde;
    at_1f63990::PerpAssetInfo;
    at_1effb60::PerpMeta;
    at_1ecec00::DeployerState;
}
