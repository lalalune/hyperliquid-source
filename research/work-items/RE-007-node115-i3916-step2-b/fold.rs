//! MIT. RE-007 #3916, Linux x86-64 node #115, 0x24e5d00.
use px::{quote, Books, Ctx, Mark, Oracle, Params};
use rayon::prelude::*;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod books {
    // A distinct compilation boundary for the first of the two checks.
    #[export_name = "book_for_asset"]
    pub fn get(books: &px::Books, asset: u64) -> &px::Book {
        &books.0[(asset % 10_000) as usize]
    }
}

#[inline(never)]
pub fn collect(
    ids: Vec<u64>,
    skip: &BTreeSet<u64>,
    books: &Books,
    ctx: &Ctx,
    oracle: &Oracle,
    params: &Params,
) -> Vec<(u64, Mark)> {
    ids.into_par_iter()
        .filter_map(move |asset| {
            if skip.contains(&asset) {
                return None;
            }
            let book = books::get(books, asset);
            // Capture the context before the oracle, defer its load until pricing.
            let ctx = &ctx;
            let word = oracle.px(asset);
            let mark = quote(ctx, asset, word, book, params)
                .map_or(Mark::Oracle(word), |q| Mark::Computed(q.fraction));
            Some((asset, mark))
        })
        .collect()
}

mod fixtures;
fn main() {
    fixtures::run();
}
