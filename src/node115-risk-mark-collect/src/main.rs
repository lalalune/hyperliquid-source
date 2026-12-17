//! Clean-room model of node 115 0x24e5d00: rayon 1.10 Folder::consume_iter for
//! FilterMapFolder<ListVecFolder<(u64, Mark)>, &F> over slice::Iter<u64>. MIT.
use px::{quote, Book, Books, Ctx, Oracle, OraclePx, Params};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Mark { Computed(f64), Oracle(u64) }

pub fn pick<'a>(skip: &'a BTreeSet<u64>, books: &'a Books, ctx: &'a Ctx, oracle: &'a Oracle, p: &'a Params)
    -> impl Fn(&u64) -> Option<(u64, Mark)> + Sync + Send + 'a {
    move |&asset| {
        if skip.contains(&asset) {
            return None;
        }
        let i = (asset % 10000) as usize;
        let book = &books[i];
        // Upvar order in node 115 is (skip, books, ctx, oracle, p): ctx is mentioned before oracle.
        let ctx = ctx;
        let px = oracle.px(asset);
        Some((asset, match quote(ctx, asset, px, book, p) {
            Some(q) => Mark::Computed(q.px),
            None => Mark::Oracle(px),
        }))
    }
}

#[inline(never)]
pub fn marks(ids: &[u64], skip: &BTreeSet<u64>, books: &Books, ctx: &Ctx, oracle: &Oracle, p: &Params) -> Vec<(u64, Mark)> {
    ids.par_iter().filter_map(pick(skip, books, ctx, oracle, p)).collect()
}

fn main() {
    let ids: Vec<u64> = (0..black_box(64u64)).collect();
    let skip: BTreeSet<u64> = (0..black_box(5u64)).collect();
    let books = Books((0..64).map(|i| Book { w: [i; 36] }).collect());
    let oracle = Oracle((0..64).map(|i| OraclePx { px: i, rest: [0; 11] }).collect());
    let ctx = Ctx { w: [3; 45], on: black_box(true) };
    let v = marks(&ids, &skip, &books, &ctx, &oracle, &Params { k: 7 });
    black_box(v.len());
}
