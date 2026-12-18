#![allow(dead_code)]
mod stand_ins;
use stand_ins::Time;
use std::num::NonZeroU64;
use serde::Deserialize;
// SPDX-License-Identifier: MIT
#[derive(Deserialize)]
pub struct OracleSnapshot {
    pxs2: Vec<OracleKindMap<OraclePx>>,
}
#[derive(Deserialize)]
struct OracleKindMap<T>([T; 3]);
#[derive(Deserialize)]
struct OraclePx {
    #[serde(rename = "u", alias = "last_update_time", default)]
    updated: Time,
    #[serde(rename = "p", alias = "px")]
    current: Px,
    #[serde(rename = "d", alias = "daily_px")]
    daily: Px,
}
#[derive(Deserialize)]
struct Px(NonZeroU64);
const _: () = assert!(size_of::<OracleKindMap<OraclePx>>() == 96);

pub type History = std::collections::VecDeque<(Time, OracleSnapshot)>;
#[inline(never)]
pub fn append(h: &mut History, dt: Time, row: OracleSnapshot) { h.push_back((dt,row)); }
