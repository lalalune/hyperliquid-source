#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use alloy_consensus::Header;
use alloy_primitives::B256;
use once_cell::sync::OnceCell;

/// A header with its block hash computed on first use.
pub struct HashedHeader {
    pub header: Header,
    pub hash: OnceCell<B256>,
}

impl HashedHeader {
    #[inline(never)]
    pub fn hash(&self) -> B256 {
        *self.hash.get_or_init(|| self.header.hash_slow())
    }
}

fn main() {
    let h = HashedHeader {
        header: Header { number: std::env::args().count() as u64, ..Default::default() },
        hash: OnceCell::new(),
    };
    println!("{}", std::hint::black_box(&h).hash());
}
