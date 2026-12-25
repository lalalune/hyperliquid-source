// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use rmp_serde::decode::Error;
use serde::{de::value::U8Deserializer, Deserialize};
use std::hint::black_box;
#[derive(Deserialize)]
struct Token(u64);
#[derive(Deserialize)]
struct UsdcNtlScaleSerde(f64, Token);
#[derive(Deserialize)]
#[serde(from = "UsdcNtlScaleSerde")]
struct Rate(f64);
impl From<UsdcNtlScaleSerde> for Rate {
    fn from(s: UsdcNtlScaleSerde) -> Self {
        Self(s.0)
    }
}
fn main() {
    black_box(<Error as serde::de::Error>::custom::<std::fmt::Arguments> as *const ());
    black_box(Rate::deserialize::<U8Deserializer<Error>> as *const ());
}
