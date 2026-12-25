#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    abci_book_b::exercise();
}
