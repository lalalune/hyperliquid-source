#![allow(dead_code)]
use std::hint::black_box;
use orderref::*;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod find {
    use super::*;
    #[inline(never)]
    pub fn order_ref<'a>(book: &'a Book, user: &User, oid: u64) -> Option<(&'a Order, Kind)> {
        if let Some(&i) = book.oids.get(&oid) {
            let Some(Entry::Occupied(node)) = book.slab.get(i) else { return None };
            return (node.user == *user).then_some((&node.order, Kind::Resting));
        }
        let state = book.users.get(user)?;
        let tracked = state.orders.get(&oid)?;
        Some((tracked.order(), Kind::Waiting))
    }
}

pub mod company {
    use super::*;
    #[inline(never)] pub fn c1(b: &Book, u: &User) -> usize { b.users.get(u).map_or(0, |s| s.head[1] as usize) }
    #[inline(never)] pub fn c2(b: &Book, u: &User) -> usize { b.users.get(u).map_or(1, |s| s.tail[2] as usize) }
    #[inline(never)] pub fn c3(s: &UserState, k: u64) -> u64 { s.orders.get(&k).map_or(2, |t| t.order().body[3]) }
    #[inline(never)] pub fn c4(s: &UserState, k: u64) -> u64 { s.orders.get(&k).map_or(3, |t| t.order().body[5]) }
    #[inline(never)] pub fn c5(b: &Book, k: u64) -> usize { b.oids.get(&k).copied().unwrap_or(4) }
    #[inline(never)] pub fn c6(b: &Book, k: u64) -> usize { b.oids.get(&k).copied().unwrap_or(7) }
}

fn main() {
    if let Some((b, u, k)) = black_box(None::<(&Book, &User, u64)>) {
        black_box(find::order_ref(b, u, k));
        black_box(company::c1(b, u));
        black_box(company::c2(b, u));
        black_box(company::c5(b, k));
        black_box(company::c6(b, k));
        if let Some(s) = black_box(None::<&UserState>) {
            black_box(company::c3(s, k));
            black_box(company::c4(s, k));
        }
    }
}
