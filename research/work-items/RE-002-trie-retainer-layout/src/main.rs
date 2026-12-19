use alloy_trie::{HashBuilder, proof::ProofRetainer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(trie_drop::sizes as *const ());
    black_box(trie_drop::discard as *const ());
    black_box(std::ptr::drop_in_place::<HashBuilder> as *const ());
    black_box(std::ptr::drop_in_place::<Option<ProofRetainer>> as *const ());
}
