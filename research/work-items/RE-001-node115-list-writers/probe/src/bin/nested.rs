//! Compact JSON writers of maps inside maps.
use list_writers::{Address, Amount, Digest, L1Map, Shown};
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
struct Token(usize);

#[derive(Serialize)]
struct Allowances {
    index: Token,
    by_user: L1Map<Address, L1Map<Address, Token>>,
    of_user: L1Map<Address, Token>,
    amount: Amount,
    digest: Digest,
    shown: Shown,
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Writer<T> = fn(&T) -> serde_json::Result<Vec<u8>>;

fn main() {
    black_box((|x| serde_json::to_vec(x)) as Writer<Allowances>);
    black_box((|x| serde_json::to_vec(x)) as Writer<Vec<Amount>>);
}
