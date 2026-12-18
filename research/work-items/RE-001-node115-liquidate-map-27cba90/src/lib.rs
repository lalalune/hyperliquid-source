use alt_state_decode::Address;
use serde::Deserialize;
use small_map::SmallMap;
use std::{collections::BTreeSet, hint::black_box};

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Asset(u32);
#[derive(Deserialize)]
pub enum LiquidateRequest {
    Cross { liquidator_to_assets: Option<SmallMap<Address, BTreeSet<Asset>>> },
    Isolated { asset: Asset },
}
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Request {
    Liquidate(LiquidateRequest),
    Number(u64),
}
#[derive(Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum Tagged {
    Liquidate(LiquidateRequest),
    Number(u64),
}
#[inline(never)]
pub fn exercise(data: &[u8]) {
    black_box(walk as fn(_));
    drop(black_box(rmp_serde::from_slice::<Request>(data)));
    drop(black_box(rmp_serde::from_slice::<Tagged>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Request>(text)));
        drop(black_box(serde_json::from_str::<Tagged>(text)));
    }
}
#[inline(never)]
pub fn walk(set: BTreeSet<Asset>) {
    for item in set {
        black_box(item);
    }
}
