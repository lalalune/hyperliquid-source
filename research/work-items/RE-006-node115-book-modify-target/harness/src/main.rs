//! Find the order that a modify request names and check that the new order may replace it. One instance per kind of market.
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
pub trait Market: Sized {}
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
        for c in children { if let Some(t) = book.find_mut(user, c.0) { t.links.parent = Some(oid); } }
    }
    /// Take over the links of the terms of an earlier order: drop child ids that do not exist, then link parent, peer and children.
    #[inline(never)]
    pub fn relink<M: Market>(book: &mut Book<M>, user: User, oid: u64, terms: Terms) {
        let mut l = terms.links;
        l.children.retain(|c| find::terms(book, user, c.0).is_some());
        if let Some(p) = l.parent { adopt(book, user, p, vec![Oid(oid)]); }
        if let Some(q) = l.peer { if book.find_mut(user, q).is_some() { pair(book, user, oid, q); } }
        adopt(book, user, oid, l.children);
    }
}

/// Build device: other users of the id map, so that its lookup keeps a function of its own beside `get`.
#[inline(never)]
fn more_ids(m: &mut IndexMap<u64, usize, FxBuildHasher>, k: u64) -> bool { m.swap_remove(&k); m.insert(k, 1); m.pop(); m.contains_key(&k) }

pub mod modify {
    use super::*;
    /// Find the order that a modify request names and check that the new order may replace it.
    #[inline(never)]
    pub fn target<M>(book: &Book<M>, user: User, id: &OrderId, may_miss: bool, new: &mut NewOrder) -> Result<Option<(u64, Terms)>, L1Err> {
        let oid = match *id { OrderId::Cloid(c) if !id.is_oid() => book.by_cloid(user, &c), OrderId::Oid(o) => Some(o), _ => None };
        if let Some(oid) = oid { if let Some(Waiting::Trig(_)) = book.users.get(&user).and_then(|u| u.waiting.get(&oid)) { return Err(L1Err::Unfit); } }
        let found = match oid { Some(oid) => match book.find(user, oid) { Some((t, k)) => Some((oid, t, k)), None => None }, None => None };
        let Some((oid, t, k)) = found else { return if may_miss { Ok(None) } else { Err(L1Err::Missing) } };
        let kind = new.kind;
        if t.reduce_only != new.reduce_only { return Err(L1Err::Unfit); }
        if t.side != new.side || (t.links.parent.is_some() && matches!(kind, OrderType::Limit(_))) { return Err(L1Err::Unfit); }
        if !may_miss {
            match k {
                Kind::Waiting => if matches!(kind, OrderType::Limit(_)) { return Err(L1Err::Unfit); },
                Kind::Resting => match kind {
                    OrderType::Limit(Tif::T0) => {}
                    OrderType::Limit(Tif::T2) => new.kind = OrderType::Limit(Tif::T0),
                    OrderType::Limit(Tif::T1 | Tif::T3 | Tif::T4) | OrderType::Trigger(_) => return Err(L1Err::Unfit),
                },
            }
        }
        Ok(Some((oid, t.clone())))
    }
}

fn both<M: 'static + Market>() {
    black_box(modify::target::<M> as fn(_, _, _, _, _) -> _);
    black_box(find::order_ref::<M> as fn(_, _, _) -> _); black_box(links::relink::<M> as fn(_, _, _, _));
    black_box(links::detach::<M> as fn(_, _, _)); black_box(links::pair::<M> as fn(_, _, _, _)); black_box(links::adopt::<M> as fn(_, _, _, _));
}
fn main() {
    both::<Perp>(); both::<Spot>();
    black_box(more_ids as fn(_, _) -> _); black_box(links::glue());
    extra::keep::<Perp, Spot>();
}
