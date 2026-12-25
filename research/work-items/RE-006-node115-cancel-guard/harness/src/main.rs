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
    /// The same lookup with the key passed as one (oid, user) value and
    /// destructured on entry. The cancel guard inlines this one; the
    /// destructuring is what leaves the 16-byte aligned user copy and the
    /// separate oid slot that node 115 has at rsp+0x30 and rsp+0x28.
    #[inline]
    pub fn order_by_key<'a>(book: &'a Book, key: (u64, User)) -> Option<(&'a Order, Kind)> {
        let (oid, user) = key;
        if let Some(&i) = book.oids.get(&oid) {
            let Some(Entry::Occupied(node)) = book.slab.get(i) else { return None };
            return (node.user == user).then_some((&node.order, Kind::Resting));
        }
        let state = book.users.get(&user)?;
        let tracked = state.orders.get(&oid)?;
        Some((tracked.order(), Kind::Waiting))
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
/// Reason byte of the cancel reject (RE-006-node115-orderbook-cancel-by-id-match):
/// the guard returns Some(Missing) = 0, Some(Other) = 1 or None = 2.
pub enum Why { Missing = 0, Other = 1 }

pub mod guard {
    use super::*;
    /// Called with check set by cancel_order (0x2c6ad70) for both books.
    /// Unknown order -> Missing; an order the user also tracks as waiting,
    /// or an order whose word 7 or flag byte or word 3 is set -> Other;
    /// otherwise None (the cancel goes ahead). Field meanings are not known.
    #[inline(never)]
    pub fn cancel_guard(book: &Book, user: &User, oid: u64) -> Option<Why> {
        let Some((order, _)) = find::order_by_key(book, (oid, *user)) else { return Some(Why::Missing) };
        if book.users.get(user).is_some_and(|s| s.orders.contains_key(&oid)) {
            return Some(Why::Other);
        }
        if order.body[7] != 0 || order.body[1] as u8 != 0 {
            return Some(Why::Other);
        }
        (order.body[3] != 0).then_some(Why::Other)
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
        black_box(guard::cancel_guard(b, u, k));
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
