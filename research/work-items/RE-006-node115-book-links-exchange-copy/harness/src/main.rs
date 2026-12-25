//! Links between the resting and waiting orders of one user: parent and children, and pairs of orders of which one cancels
//! the other. One instance per kind of market. Compiled for comparison with node #115, never run. Names are descriptive.
mod book;
use book::*;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::LazyLock;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Markers for the two kinds of market. Build device: they keep the twin functions apart.
pub struct Perp;
pub struct Spot;
pub trait Market { const ID: u8; }
impl Market for Perp { const ID: u8 = 0; }
impl Market for Spot { const ID: u8 = 1; }
/// Reason of a removal; the code below passes 11.
#[derive(Clone, Copy, Debug)]
pub enum Why { R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, PeerGone, R12 }
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum CancelErr { Missing = 0, Other = 1 }

pub mod find {
    use super::*;
    /// Terms of an order by user and id.
    #[inline(never)]
    pub fn order_ref<'a, M>(book: &'a Book<M>, user: &User, oid: u64) -> Option<(&'a Terms, Kind)> { book.find(user, oid) }
}

pub mod links {
    use super::*;
    /// Clear the peer link of an order and of its peer.
    #[inline(never)]
    pub fn detach<M>(book: &mut Book<M>, user: User, oid: u64) {
        let Some(t) = book.find_mut(user, oid) else { return };
        if let Group::Peer(p) = std::mem::replace(&mut t.links.group, Group::None) {
            if let Some(t) = book.find_mut(user, p) { t.links.group = Group::None; }
        }
    }
    /// Make two orders the peers of each other.
    #[inline(never)]
    pub fn pair<M>(book: &mut Book<M>, user: User, x: u64, y: u64) {
        if let Some(t) = book.find_mut(user, x) { t.links.group = Group::Peer(y); }
        if let Some(t) = book.find_mut(user, y) { t.links.group = Group::Peer(x); }
    }
    /// Give an order more child orders and set the parent link of each child.
    #[inline(never)]
    pub fn adopt<M>(book: &mut Book<M>, user: User, oid: u64, children: Vec<Oid>) {
        if let Some(t) = book.find_mut(user, oid) {
            for &c in &children { if !t.links.children.contains(&c) { t.links.children.push(c); } }
        }
        for c in children { if let Some(t) = book.find_mut(user, c.0) { t.links.parent = Some(oid); } }
    }
}

/// Command line of the process, forced (not read) when the peer is in the skip set.
pub static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

pub mod cancel {
    use super::*;
    /// Placeholder for the function that removes one order (0x23ce3e0, 0x23d0600). It can panic, as the real one can.
    #[inline(never)]
    pub fn remove<M: Market>(book: &mut Book<M>, oid: u64, user: &User, a: u64, b: u64, why: Why) {
        if black_box(oid) == 99 { panic!() }
        black_box((book, oid, user, a, b, why, M::ID));
    }
    /// Cancel an order after its child orders, user by reference.
    #[inline(never)]
    pub fn by_ref<M: Market>(book: &mut Book<M>, user: &User, oid: u64, a: u64, b: u64, why: Why) -> Result<(), CancelErr> {
        let Some((t, _)) = book.find_by(*user, oid) else { return Err(CancelErr::Missing) };
        let children = &t.links.children;
        for c in children[..children.len()].to_vec() { let _ = by_ref(book, user, c.0, a, b, why); }
        remove(book, oid, user, a, b, why);
        Ok(())
    }
    /// Cancel an order after its child orders, user by value.
    #[inline(never)]
    pub fn by_value<M: Market>(book: &mut Book<M>, user: User, oid: u64, a: u64, b: u64, why: Why) -> Result<(), CancelErr> {
        let Some((t, _)) = book.find_by(user, oid) else { return Err(CancelErr::Missing) };
        let children = &t.links.children;
        for c in children[..children.len()].to_vec() { let _ = by_value(book, user, c.0, a, b, why); }
        remove(book, oid, &user, a, b, why);
        Ok(())
    }
    /// Cancel the peer of an order unless the peer is in the skip set.
    #[inline(never)]
    fn peer_ref<M: Market>(book: &mut Book<M>, user: User, oid: u64, skip: &BTreeMap<u64, ()>, a: u64, b: u64) {
        let Some((t, _)) = book.find_by(user, oid) else { return };
        let Group::Peer(id) = t.links.group else { return };
        if skip.get(&id).is_some() { LazyLock::force(&ARGUMENTS); return; }
        links::detach(book, user, id);
        let _ = by_ref(book, &user, id, a, b, Why::PeerGone);
    }
    #[inline(never)]
    fn peer_value<M: Market>(book: &mut Book<M>, user: User, oid: u64, skip: &BTreeMap<u64, ()>, a: u64, b: u64) {
        let Some((t, _)) = book.find_by(user, oid) else { return };
        let Group::Peer(id) = t.links.group else { return };
        if skip.get(&id).is_some() { LazyLock::force(&ARGUMENTS); return; }
        links::detach(book, user, id);
        let _ = by_value(book, user, id, a, b, Why::PeerGone);
    }
    /// Build device: the only callers of the two private functions above, so that the skip set is passed as root and height.
    #[inline(never)]
    pub fn drive_ref(book: &mut Book<Perp>, user: &User, oid: u64, a: u64, b: u64) {
        let skip: BTreeMap<u64, ()> = black_box(BTreeMap::new());
        peer_ref(book, *user, oid, &skip, a, b);
        peer_ref(book, *user, oid + 1, &skip, b, a);
    }
    #[inline(never)]
    pub fn drive_value(book: &mut Book<Spot>, user: &User, oid: u64, a: u64, b: u64) {
        let skip: BTreeMap<u64, ()> = black_box(BTreeMap::new());
        peer_value(book, *user, oid, &skip, a, b);
        peer_value(book, *user, oid + 1, &skip, b, a);
    }
}

fn both<M: 'static>() {
    black_box(find::order_ref::<M> as fn(_, _, _) -> _);
    black_box(links::detach::<M> as fn(_, _, _)); black_box(links::pair::<M> as fn(_, _, _, _)); black_box(links::adopt::<M> as fn(_, _, _, _));
}
fn main() {
    both::<Perp>(); both::<Spot>();
    black_box(cancel::by_ref::<Perp> as fn(_, _, _, _, _, _) -> _); black_box(cancel::by_value::<Spot> as fn(_, _, _, _, _, _) -> _);
    black_box(cancel::drive_ref as fn(_, _, _, _, _)); black_box(cancel::drive_value as fn(_, _, _, _, _));
}
