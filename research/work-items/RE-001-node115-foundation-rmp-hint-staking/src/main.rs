use alt_state_decode::{L1Map, User};
use row_reads::*;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<K: Ord + serde::de::DeserializeOwned, V: serde::de::DeserializeOwned>(bytes: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes));
}

fn main() {
    let b = black_box(&[][..]);
    read::<User, StakingLink>(b);
    read::<UnvalidatedKeyword, Hint>(b);
    read::<String, Hint>(b);
}
