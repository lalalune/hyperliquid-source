#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
fn main() {
    std::hint::black_box(<alloy_trie::TrieAccount as From<alloy_genesis::GenesisAccount>>::from as fn(_)->_);
}
