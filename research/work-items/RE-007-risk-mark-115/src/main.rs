//! MIT. RE-007 #3916. Owned asset IDs, five-word capture and 24-byte output.
use px::{quote, Book, Books, Ctx, Mark, Oracle, OraclePx, Params};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn pick<'a>(
    skip: &'a BTreeSet<u64>,
    books: &'a Books,
    ctx: &'a Ctx,
    oracle: &'a Oracle,
    p: &'a Params,
) -> impl Fn(u64) -> Option<(u64, Mark)> + Sync + Send + 'a {
    #[repr(C)]
    struct Inputs<'a> {
        skip: &'a BTreeSet<u64>,
        books: &'a Books,
        ctx: &'a Ctx,
        oracle: &'a Oracle,
        p: &'a Params,
    }
    let inputs = Inputs {
        skip,
        books,
        ctx,
        oracle,
        p,
    };
    move |asset| {
        let args = &inputs;

        if args.skip.contains(&asset) {
            return None;
        }

        let book = px::book_for_asset(args.books, asset);
        let px = args.oracle.px(asset);
        Some((
            asset,
            quote(args.ctx, asset, px, book, args.p)
                .map_or_else(|| Mark::Oracle(px), |q| Mark::Computed(q.px)),
        ))
    }
}

#[inline(never)]
pub fn marks(
    ids: Vec<u64>,
    skip: &BTreeSet<u64>,
    books: &Books,
    ctx: &Ctx,
    oracle: &Oracle,
    p: &Params,
) -> Vec<(u64, Mark)> {
    ids.into_par_iter()
        .filter_map(pick(skip, books, ctx, oracle, p))
        .collect()
}

fn main() {
    black_box(px::push_mark as fn(_, _));
    let ids: Vec<u64> = (0..black_box(64u64)).collect();
    let skip: BTreeSet<u64> = (0..black_box(5u64)).collect();
    let books = Books((0..64).map(|i| Book { w: [i; 36] }).collect());
    let oracle = Oracle(
        (0..64)
            .map(|i| OraclePx {
                px: i,
                rest: [0; 11],
            })
            .collect(),
    );
    let ctx = Ctx {
        w: [3; 45],
        on: black_box(true),
    };
    let v = marks(ids, &skip, &books, &ctx, &oracle, &Params { k: 7 });
    black_box(v.len());
}

#[cfg(test)]
mod tests;
