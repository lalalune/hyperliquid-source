// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use serde::{Deserialize, Deserializer};
#[derive(Deserialize)]
pub struct Token(usize);
#[derive(Deserialize)]
pub struct UsdcNtlScaleSerde(f64, Token);
pub struct Scale(f64);
impl<'de> Deserialize<'de> for Scale {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        UsdcNtlScaleSerde::deserialize(d).map(|v| Scale(v.0))
    }
}

#[derive(Deserialize)]
pub struct Holder {
    x: Scale,
    y: u64,
}
