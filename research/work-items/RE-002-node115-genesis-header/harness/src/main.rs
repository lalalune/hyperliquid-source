#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    let b: chainspec::ChainSpecBuilder = bb(Default::default());
    let g = bb(genesis::Genesis::default());
    bb(chainspec::make_genesis_header(&g, &b.hardforks));
    bb(b.build());
    let f: fn(genesis::GenesisAccount) -> alloy_trie::TrieAccount = Into::into;
    bb(f);
}
