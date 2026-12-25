// MIT. Exercise multiple distinct field visitors, as in the original any_num census.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[derive(serde::Deserialize)]
struct Book { symbol: String, bids: Vec<u64>, asks: Vec<u64>, time: u64, seq: u64 }
#[derive(serde::Deserialize)]
struct Pair { base: String, quote: String }
#[derive(serde::Deserialize)]
struct Venue { name: String, id: u64, active: bool }
pub fn read(data: &[u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<Book>(data));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Pair>(data));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Venue>(data));
}
