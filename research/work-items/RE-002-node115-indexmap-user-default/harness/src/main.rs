//! Users of `IndexMap<[u8; 20], Row>::entry(user).or_default()`.
#![forbid(unsafe_code)]
use base::{Row, User};
use indexmap::IndexMap;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn whole<R: Row>(m: &mut IndexMap<User, R>, k: User) -> &mut R {
    m.entry(k).or_default()
}
#[inline(never)]
fn time<R: Row>(m: &mut IndexMap<User, R>, k: User) -> i64 {
    m.entry(k).or_default().time()
}
#[inline(never)]
fn mark<R: Row>(m: &mut IndexMap<User, R>, k: User) -> bool {
    m.entry(k).or_default().mark()
}
#[inline(never)]
fn run<R: Row>(k: User) {
    let mut m = IndexMap::<User, R>::new();
    black_box(whole(&mut m, k));
    black_box(time(&mut m, k));
    black_box(mark(&mut m, k));
}

fn main() {
    let k = black_box([1u8; 20]);
    base::grow(k);
    run::<base::Arrays>(k);
    run::<base::Pairs>(k);
    run::<base::Fours>(k);
}
