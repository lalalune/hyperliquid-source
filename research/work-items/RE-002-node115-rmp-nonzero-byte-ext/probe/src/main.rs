use serde::Deserialize;
use std::hint::black_box;
use std::num::{NonZeroU8, NonZeroU32};

#[derive(Deserialize)]
#[serde(rename = "_ExtStruct")]
#[allow(dead_code)]
struct Record<T>((T, T));

fn main() {
    let b: &[u8] = black_box(&[]);
    let _ = black_box(rmp_serde::from_slice::<Record<NonZeroU8>>(b));
    let _ = black_box(rmp_serde::from_slice::<Record<NonZeroU32>>(b));
}
