//! Probe for the alloy-genesis 2.1.1 conversion of a genesis account into an alloy-trie 0.9.5 TrieAccount.
//! Compiled for static comparison with node #115 only; it is never run.
use alloy_genesis::GenesisAccount;
use alloy_trie::TrieAccount;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn trie_account(account: GenesisAccount) -> TrieAccount {
    account.into()
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    std::hint::black_box((trie_account as usize, arguments));
}
