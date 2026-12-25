// MIT. Layout witnesses for fields outside the Time comparison.
use std::num::NonZeroU64;

#[derive(Debug)]
pub struct Time(pub chrono::NaiveDateTime);

#[derive(Debug)]
pub struct Block {
    proposer: [u8; 20],
    tx_hashes: Vec<[u8; 32]>,
    time: Time,
    parent: (NonZeroU64, [u64; 30]),
}

fn main() {
    let b = Block {
        proposer: [0; 20],
        tx_hashes: Vec::new(),
        time: Time(Default::default()),
        parent: (NonZeroU64::MIN, [0; 30]),
    };
    println!("{:?}", &std::hint::black_box(&b));
}
