// SPDX-License-Identifier: MIT
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serialize;
#[derive(Serialize)]
struct FeeRateMapSerde([f64; 4]);
#[derive(Serialize)]
struct TrialRates([f64; 4]);
#[inline(never)]
fn encode<T: Serialize>(t: &T) -> usize {
    let mut out = rmp_serde::Serializer::new(Vec::new());
    t.serialize(&mut out).unwrap();
    out.into_inner().len() + rmp_serde::to_vec(t).unwrap().len()
}
fn main() {
    let x = std::hint::black_box(7u16);
    std::hint::black_box(encode(&(x, 3u32)) + encode(&(x, x, 3u64)) + encode(&(x, 3i32, x, x, x)));
    std::hint::black_box(
        encode(&(3u8, 4u8)) + encode(&(x, x, x)) + encode(&(x, x)) + encode(&(1u8, x, x, x)),
    );
    let x = std::hint::black_box(0.25f64);
    std::hint::black_box(encode(&Combo {
        x,
        val: String::new(),
        yy: vec![x],
        text: b"T",
        t: false,
        cell: (0, 0, 1),
    }));
    std::hint::black_box(
        encode(&vec![x]) + encode(&vec![1u64]) + encode(&vec![1u8, 2, 3]) + encode(&"test"),
    );
    let values = std::hint::black_box([0.0, -0.5, 1.0, 2.0]);
    std::hint::black_box(encode(&FeeRateMapSerde(values)) + encode(&TrialRates(values)));
}
#[derive(Serialize)]
struct Combo<'a> {
    x: f64,
    val: String,
    yy: Vec<f64>,
    text: &'a [u8],
    t: bool,
    cell: (u8, i8, u32),
}
