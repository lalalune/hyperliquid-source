// SPDX-License-Identifier: MIT
#[derive(serde::Deserialize)]
enum Payload { Empty, Data(Vec<u8>, [u64; 32], [u64; 3]) }

#[derive(serde::Deserialize)]
struct UsdcNtlScaleSerde(f64, u64);

#[derive(serde::Deserialize)]
#[serde(from = "UsdcNtlScaleSerde")]
struct Rate(f64);

impl From<UsdcNtlScaleSerde> for Rate {
    fn from(pair: UsdcNtlScaleSerde) -> Self { Self(pair.0) }
}

#[derive(serde::Deserialize)]
struct Fields {
    rate: Rate,
    row: Payload,
}
fn main() {
    std::hint::black_box(rmp_serde::from_slice::<Fields>(std::hint::black_box(&[]))).ok();
}
