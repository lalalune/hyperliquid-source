//! Take over the links of an order for its replacement: parent, peer and child orders. One instance per kind of market.
//! Compiled for comparison with node #115, never run. Names are descriptive.
mod book;
mod extra;
use book::*;
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Markers for the two kinds of market. Build device: they keep the twin functions apart.
pub struct Perp;
pub struct Spot(pub u64);
pub trait Market: Sized {
    /// Empty function behind the third arm of the parent match. Only its attribute matters, see README.
    #[cold]
    fn rare() {}
}
impl Market for Perp {}
impl Market for Spot {}

pub mod find {
    use super::*;
    /// Terms of an order by user and id, and where the order was found.
    #[inline(never)]
    pub fn order_ref<M>(book: &Book<M>, user: User, oid: u64) -> Option<(&Terms, Kind)> { book.find(user, oid) }
    /// The terms alone.
    pub fn terms<M>(book: &Book<M>, user: User, oid: u64) -> Option<&Terms> { order_ref(book, user, oid).map(|(t, _)| t) }
}

pub mod links {
    use super::*;
    /// Build device: the address of the drop glue is taken in the unit of the functions below.
    #[inline(never)]
    pub fn glue() -> unsafe fn(*mut Option<Linked>) { std::ptr::drop_in_place::<Option<Linked>> }
    /// Clear the peer link of an order and of its peer.
    #[inline(never)]
    pub fn detach<M>(book: &mut Book<M>, user: User, oid: u64) {
        let Some(t) = book.find_mut(user, oid) else { return };
        if let Some(p) = t.links.peer.take() { if let Some(t) = book.find_mut(user, p) { t.links.peer = None; } }
    }
    /// Make two orders the peers of each other.
    #[inline(never)]
    pub fn pair<M>(book: &mut Book<M>, user: User, x: u64, y: u64) {
        if let Some(t) = book.find_mut(user, x) { t.links.peer = Some(y); }
        if let Some(t) = book.find_mut(user, y) { t.links.peer = Some(x); }
    }
    /// Give an order more child orders and set the parent link of each child.
    #[inline(never)]
    pub fn adopt<M>(book: &mut Book<M>, user: User, oid: u64, children: Vec<Oid>) {
        if let Some(t) = book.find_mut(user, oid) {
            for &c in &children { if !t.links.children.contains(&c) { t.links.children.push(c); } }
        }
        for c in children { if let Some(t) = book.find_mut(user, c.0) { t.links.parent = Parent::Order(oid); } }
    }
    /// Take over the links of the terms of an earlier order: drop child ids that do not exist, then link parent, peer and children.
    #[inline(never)]
    pub fn relink<M: Market>(book: &mut Book<M>, user: User, oid: u64, terms: Terms) {
        let mut l = terms.links;
        l.children.retain(|c| find::terms(book, user, c.0).is_some());
        match l.parent { Parent::None => {} Parent::Order(p) => adopt(book, user, p, vec![Oid(oid)]), Parent::Other(_) => M::rare() }
        if let Some(q) = l.peer { if book.find_mut(user, q).is_some() { pair(book, user, oid, q); } }
        adopt(book, user, oid, l.children);
    }
}

/// Build device: other users of the id map, so that its lookup keeps a function of its own beside `get`.
#[inline(never)]
fn more_ids(m: &mut IndexMap<u64, usize, FxBuildHasher>, k: u64) -> bool { m.swap_remove(&k); m.insert(k, 1); m.pop(); m.contains_key(&k) }

fn both<M: 'static + Market>() {
    black_box(find::order_ref::<M> as fn(_, _, _) -> _); black_box(links::relink::<M> as fn(_, _, _, _));
    black_box(links::detach::<M> as fn(_, _, _)); black_box(links::pair::<M> as fn(_, _, _, _)); black_box(links::adopt::<M> as fn(_, _, _, _));
}
fn main() {
    both::<Perp>(); both::<Spot>();
    black_box(more_ids as fn(_, _) -> _); black_box(links::glue());
    extra::keep::<Perp, Spot>();
}
