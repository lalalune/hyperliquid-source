#![forbid(unsafe_code)]
use primitive_types::{H160, H256, U256};
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct L1TxHash(pub H256);

#[derive(Deserialize)]
pub struct AbciDigest(pub H256);

#[derive(Deserialize)]
pub struct Address(pub H160);

#[inline(never)]
fn read<T: serde::de::DeserializeOwned>(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<T>(data)));
}

fn main() {
    let data = black_box(&[] as &[u8]);
    read::<L1TxHash>(data);
    read::<Vec<L1TxHash>>(data);
    read::<Option<L1TxHash>>(data);
    read::<std::collections::BTreeMap<L1TxHash, ()>>(data);
    read::<AbciDigest>(data);
    read::<Address>(data);
    read::<U256>(data);
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
