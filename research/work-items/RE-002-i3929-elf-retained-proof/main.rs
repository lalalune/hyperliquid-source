use alloy_trie::root::ordered_trie_root;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(ordered_trie_root::<Vec<u8>> as *const ());
}
