#![forbid(unsafe_code)]
// Layout probe only. The field types model drop and niche requirements.
#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
struct Clearinghouse {
    meta: Vec<(String, u64)>,
    user_states: std::collections::BTreeMap<String, Vec<u8>>,
    oracle: Vec<(u64, Vec<u64>)>,
    rest: [[u64; 17]; 9],
}
#[derive(Deserialize)]
struct Clearinghouses(Vec<Clearinghouse>);
const _: () = assert!(size_of::<Clearinghouse>() == 1296);
#[derive(Deserialize)]
struct PerpDex {
    books: Vec<(String, u64)>,
    auctions: std::collections::BTreeMap<String, Vec<u8>>,
    params: Vec<(u64, Vec<u64>)>,
    rest: [[u64; 11]; 5],
}
#[derive(Deserialize)]
struct PerpDexs(Vec<PerpDex>);
#[derive(Deserialize)]
struct Log {
    topics: Vec<[u8; 32]>,
    data: std::collections::BTreeMap<String, Vec<u8>>,
    tail: [u8; 32],
}
#[derive(Deserialize)]
struct ReceiptWire {
    tx_type: u8,
    success: bool,
    cumulative_gas_used: u64,
    logs: Vec<Log>,
}
const _: () = assert!(size_of::<PerpDex>() == 512 && size_of::<ReceiptWire>() == 40);
pub fn exercise(bytes: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Clearinghouses>(bytes)));
    drop(black_box(rmp_serde::from_slice::<PerpDexs>(bytes)));
    drop(black_box(rmp_serde::from_slice::<Vec<ReceiptWire>>(bytes)));
}
