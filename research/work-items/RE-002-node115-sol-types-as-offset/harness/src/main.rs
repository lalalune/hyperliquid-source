use alloy_sol_types::{sol_data, SolType};
use std::hint::black_box;
fn main() {
    let d: Vec<u8> = black_box(vec![0u8; 128]);
    let _ = black_box(sol_data::String::abi_decode(&d));
    let _ = black_box(sol_data::Bytes::abi_decode(&d));
    for i in 0..4 { let _ = black_box(const_hex::encode(black_box(&d[i..]))); }
    let _ = black_box(const_hex::encode(black_box(&d[3..9])));
    let _ = black_box(const_hex::encode(black_box(&d[7..])));
}
