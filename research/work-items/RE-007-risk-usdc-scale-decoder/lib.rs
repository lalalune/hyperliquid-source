// SPDX-License-Identifier: MIT
#[derive(serde::Deserialize)]
enum Payload {
    Empty,
    Data(Vec<u8>, [u64; 32], [u64; 3]),
}

#[derive(serde::Deserialize)]
pub struct UsdcNtlScaleSerde(f64, Token);

#[derive(serde::Deserialize)]
#[serde(from = "UsdcNtlScaleSerde")]
struct Rate(f64);

impl From<UsdcNtlScaleSerde> for Rate {
    fn from(pair: UsdcNtlScaleSerde) -> Self {
        Self(pair.0)
    }
}

#[derive(serde::Deserialize)]
pub struct Fields {
    rate: Rate,
    row: Payload,
}

#[derive(serde::Deserialize)]
struct Token(u64);
pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
#[inline(never)]
pub fn keep() {
    use serde::Deserialize;
    std::hint::black_box(f64::deserialize::<&'static mut Reader> as fn(_) -> _);
    std::hint::black_box(UsdcNtlScaleSerde::deserialize::<&'static mut Reader> as fn(_) -> _);
    std::hint::black_box(Fields::deserialize::<&'static mut Reader> as fn(_) -> _);
}
