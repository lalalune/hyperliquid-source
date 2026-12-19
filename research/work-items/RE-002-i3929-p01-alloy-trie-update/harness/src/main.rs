#![forbid(unsafe_code)]
use std::hint::black_box as bb; #[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::{keccak256, B256};
use alloy_trie::{HashBuilder, Nibbles};
fn main() {
    let n = bb(std::env::args().count());
    let mut hb = HashBuilder::default().with_updates(n > 3);
    let mut keys: Vec<B256> = (0..n as u64 + 4).map(|i| keccak256(i.to_be_bytes())).collect();
    keys.sort();
    for (i, k) in keys.iter().enumerate() {
        let _ = i; hb.add_leaf(Nibbles::unpack(k), k.as_slice());
    }
    println!("{:?}", hb.root());
    let (h, u) = hb.split();
    println!("{} {}", bb(&h).stack.len(), u.len());
    for (_, b) in u { println!("{}", trie_dep::drop_branch(bb(b))); }
    let mut a: Vec<u64> = bb(Vec::new()); a.reserve(bb(n)); a.push(n as u64);
    let mut c: Vec<[u8; 24]> = bb(Vec::new()); c.reserve(bb(n + 1)); c.push([n as u8; 24]);
    let mut w: Vec<u16> = bb(Vec::new()); w.reserve(bb(n + 2)); w.push(n as u16);
    println!("{} {} {}", bb(a).len(), bb(c).len(), bb(w).len());
}
