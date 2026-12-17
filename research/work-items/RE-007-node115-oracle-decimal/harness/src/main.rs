//! Keeps the oracle prices and several users of the error's drop glue.

mod oracle;

use error::Error;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn error(which: usize) -> Error {
    match which {
        0 => Error::E62(String::new()),
        1 => Error::E1([1; 20]),
        _ => Error::E82("other".into()),
    }
}

fn main() {
    let oracle = oracle::Oracle { rows: Vec::new() };
    let meta = oracle::PerpMeta {
        rows: Vec::new(),
        words: [0; 7],
        dex: 0,
    };
    let _ = black_box(black_box(&oracle).prices(black_box(&meta)));
    drop(black_box(error(black_box(1))));
    drop(black_box(error(black_box(2))));
    let _ = black_box(oracle::discard(black_box(Err(error(black_box(1))))));
    let _ = black_box(error::succeeded(black_box(Err(error(black_box(1))))));
    oracle::discard_both(error(black_box(1)), error(black_box(0)));
}
