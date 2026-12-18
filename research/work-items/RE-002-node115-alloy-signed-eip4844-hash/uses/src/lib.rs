//! Signed<TxEip4844>::hash of alloy-consensus: the hash is cached in a OnceLock and the closure calls tx_hash.
use alloy_consensus::{transaction::TxHashable, Signed, TxEip4844};
use std::hint::black_box;

pub fn run() {
    let a: &Signed<TxEip4844> = black_box(Box::leak(Box::new(black_box(None::<Signed<TxEip4844>>).unwrap())));
    println!("{}", a.hash());
    println!("{}", a.tx().tx_hash(a.signature()));
}
