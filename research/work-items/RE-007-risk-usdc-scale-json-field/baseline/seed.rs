// SPDX-License-Identifier: MIT
mod jem_shim;
use serde::{Deserialize, Deserializer};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

#[derive(Deserialize)]
struct Token(usize);
#[derive(Deserialize)]
struct UsdcNtlScaleSerde(f64, Token);
struct Scale(f64);
impl<'de> Deserialize<'de> for Scale {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        UsdcNtlScaleSerde::deserialize(d).map(|v| Scale(v.0))
    }
}

#[derive(Deserialize)]
struct Holder {
    x: Scale,
    y: u64,
}

fn main() {
    black_box(serde_json::from_slice::<Holder> as fn(&'static [u8]) -> _);
    black_box(serde_json::from_slice::<UsdcNtlScaleSerde> as fn(&'static [u8]) -> _);
}
