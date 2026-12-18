// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use serde::Deserialize;
use small_map::SmallMap;
use std::collections::VecDeque;

#[derive(Deserialize)]
pub struct ReferenceOracleConfigs {
    d: ReferenceOracleConfig,
    #[serde(default = "empty")]
    kto: SmallMap<ReferenceOracleKey, ReferenceOracleConfigChange>,
}
fn empty<K, V>() -> SmallMap<K, V> {
    SmallMap::Small(VecDeque::new())
}

#[derive(Deserialize)]
struct ReferenceOracleConfig {
    m: ReferenceOracleMode,
    n: usize,
    #[serde(default = "rate")]
    r: f64,
    #[serde(default)]
    k: bool,
    #[serde(default)]
    c: bool,
}
fn rate() -> f64 {
    0.05
}

#[derive(Deserialize)]
pub struct ReferenceOracleConfigChange {
    m: Option<ReferenceOracleMode>,
    n: Option<usize>,
    r: Option<f64>,
    k: Option<bool>,
    c: Option<bool>,
}
#[derive(Deserialize)]
enum ReferenceOracleMode {
    #[serde(rename = "e")]
    Enable,
    #[serde(rename = "a")]
    Auto,
    #[serde(rename = "d")]
    Disable,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(Perp, OracleKind),
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Perp(usize);
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
