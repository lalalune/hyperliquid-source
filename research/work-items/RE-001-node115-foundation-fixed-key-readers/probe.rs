// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use primitive_types::{H160, H256};
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! key {
    ($name:ident, $inner:ty) => {
        #[derive(Deserialize, PartialOrd, Ord, PartialEq, Eq)]
        pub struct $name(pub $inner);
    };
}
key!(Address, H160);
key!(PlainUser, H160);
key!(ShortDeployer, PlainUser);
key!(User, Address);
key!(OutcomeDeployer, User);
key!(BridgeValidator, H256);
key!(L1Hash, H256);
key!(L1TxHash, H256);

fn map<K: serde::de::DeserializeOwned + Ord>(bytes: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<std::collections::BTreeMap<K, ()>>(bytes));
}

fn main() {
    let b = black_box(&[][..]);
    map::<Address>(b);
    map::<User>(b);
    map::<ShortDeployer>(b);
    map::<OutcomeDeployer>(b);
    map::<BridgeValidator>(b);
    map::<L1Hash>(b);
    map::<L1TxHash>(b);
}
