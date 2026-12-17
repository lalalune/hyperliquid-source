//! Signed<T>::hash of alloy-consensus for EIP-7702 and EIP-4844 transactions: the hash is cached in a OnceLock.
//! The transaction types are also hashed directly, as other code in the node does.
use alloy_consensus::{transaction::RlpEcdsaEncodableTx, Signed, TxEip4844Variant, TxEip7702};
use std::hint::black_box;

pub fn run() {
    let a: &Signed<TxEip7702> = black_box(Box::leak(Box::new(black_box(None::<Signed<TxEip7702>>).unwrap())));
    let b: &Signed<TxEip4844Variant> = black_box(Box::leak(Box::new(black_box(None::<Signed<TxEip4844Variant>>).unwrap())));
    println!("{} {}", a.hash(), b.hash());
    println!("{}", a.tx().tx_hash_with_type(a.signature(), black_box(4)));
    println!("{}", b.tx().tx_hash_with_type(b.signature(), 3));
}
