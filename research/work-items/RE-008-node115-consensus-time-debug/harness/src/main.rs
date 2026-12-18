//! Consensus block time newtype of node 115: a derived Debug over chrono::NaiveDateTime.
//! The Block struct is the one user seen in the node (its Debug takes the Time vtable).
use chrono::NaiveDateTime;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Clone, Copy)]
pub struct Time(pub NaiveDateTime);

#[derive(Debug)]
pub struct Block {
    pub tx_hashes: Vec<[u8; 32]>,
    pub parent: [u8; 32],
    pub time: Time,
    pub proposer: [u8; 20],
}

#[inline(never)]
pub fn show(b: &Block) -> String {
    format!("{:?}", b)
}

fn main() {
    let t = Time(NaiveDateTime::default());
    let b = Block { tx_hashes: vec![], parent: [0; 32], time: t, proposer: [0; 20] };
    println!("{}", show(std::hint::black_box(&b)));
}
