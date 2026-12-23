//! Signed<T>::hash of alloy-consensus 2.1.1 for one typed transaction per build (cargo feature): the hash
//! cell is a OnceLock whose initializer (call_once_force closure and its vtable shim) calls TxHashable::tx_hash.
use std::hint::black_box;

#[cfg(feature = "t2930")]
type Tx = alloy_consensus::TxEip2930;
#[cfg(feature = "t1559")]
type Tx = alloy_consensus::TxEip1559;
#[cfg(feature = "t4844")]
type Tx = alloy_consensus::TxEip4844;
#[cfg(feature = "t7702")]
type Tx = alloy_consensus::TxEip7702;

pub fn run() {
    let a: &alloy_consensus::Signed<Tx> = black_box(Box::leak(Box::new(black_box(None::<alloy_consensus::Signed<Tx>>).unwrap())));
    println!("{}", a.hash());
    let mut v: Vec<u64> = Vec::new();
    v.reserve(black_box(10usize));
    v.extend_from_slice(black_box(&[1u64, 2][..]));
    black_box(&v);
}
