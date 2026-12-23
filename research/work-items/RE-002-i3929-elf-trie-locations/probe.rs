use alloy_trie::{root::ordered_trie_root, nodes::LeafNodeRef, Nibbles};
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let data = std::env::args().next().unwrap_or_default().into_bytes();
    black_box(ordered_trie_root(black_box(&data)));
    let key = black_box(Nibbles::unpack(&[7, 31]));
    let mut buffer = Vec::new();
    black_box(LeafNodeRef::new(&key, black_box(&data)).rlp(&mut buffer));
}
