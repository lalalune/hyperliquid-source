#![allow(dead_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
use relref::*;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug)]
pub enum Why { A, B, C, D, E, F, G, H, I, J, K, L, M }

pub static ARGUMENTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

#[repr(align(8))]
pub struct Key(pub User);

pub mod find {
    use super::*;
    #[inline]
    pub fn order_ref<'a>(book: &'a Book, oid: u64, key: &Key) -> Option<(&'a Order, Kind)> {
        let user = &key.0;
        if let Some(&i) = book.oids.get(&oid) {
            let Some(Entry::Occupied(node)) = book.slab.get(i) else { return None };
            return (node.user == *user).then_some((&node.order, Kind::Resting));
        }
        let state = book.users.get(user)?;
        let tracked = state.orders.get(&oid)?;
        Some((tracked.order(), Kind::Waiting))
    }
}

pub mod rel {
    use super::*;
    #[inline(never)]
    pub fn g1(book: &Book, user: User, id: u64) { black_box((book, &user, id)); }
    #[inline(never)]
    pub fn g2(book: &Book, user: &User, id: u64, a: u64, b: u64, why: Why) { black_box((book, user, id, a, b, why)); }
    #[inline(never)]
    fn on_rel(book: &Book, user: User, oid: u64, skip: &std::collections::BTreeMap<u64, ( )>, a: u64, b: u64) {
        let Some((order, _)) = find::order_ref(book, oid, &Key(user)) else { return };
        let Rel::Child(id) = order.rel else { return };
        if skip.get(&id).is_some() {
            std::sync::LazyLock::force(&ARGUMENTS);
            return;
        }
        g1(book, user, id);
        g2(book, &user, id, a, b, Why::L);
    }
    #[inline(never)]
    pub fn driver(book: &Book, user: &User, oid: u64, a: u64, b: u64) {
        let skip: std::collections::BTreeMap<u64, ( )> = black_box(std::collections::BTreeMap::new());
        on_rel(book, *user, oid, &skip, a, b);
        on_rel(book, *user, oid + 1, &skip, b, a);
    }
}

fn main() {
    if let Some((b, u, k, s)) = black_box(None::<(&Book, &User, u64, &BTreeSet<u64>)>) {
        let _ = s;
        rel::driver(b, u, k, black_box(1), black_box(2));
        rel::g2(b, u, k, 5, 6, black_box(Why::C));
    }
}
