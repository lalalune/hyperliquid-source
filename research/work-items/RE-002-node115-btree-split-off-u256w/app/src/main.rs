//! RE-002 probe (MIT): BTreeMap<U256, [u64; 4]> collect + split_off + append, beside two u64-keyed layouts.
//! ruint 1.20.0: its Ord tests equality before the borrow, the order seen in node #115. Names are inferred.
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type U256 = ruint::Uint<256, 4>;
#[derive(Clone, Copy)]
pub struct Words([u64; 4]);
#[inline(never)]
fn ex_collect<K: Ord + Clone, V: Clone>(pairs: Vec<(K, V)>, k_mid: K) {
    let mut m: BTreeMap<K, V> = pairs.into_iter().collect();
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    black_box(m);
}
fn main() {
    let n: u64 = black_box(24);
    let ks: Vec<U256> = (0..n).map(U256::from).collect();
    ex_collect(ks.iter().cloned().map(|k| (k, Words([1; 4]))).collect(), U256::from(12u64));
    let ks: Vec<u64> = (0..n).collect();
    ex_collect(ks.iter().cloned().map(|k| (k, [1u64; 7])).collect(), 12u64);
    ex_collect(ks.iter().cloned().map(|k| (k, [1u64; 3])).collect(), 12u64);
}
