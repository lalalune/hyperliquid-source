//! Bookkeeping of a book when an order leaves it.
use crate::l1_map::{entry::Entry, L1Map};
use crate::user::{Stats, User};
use indexmap::IndexMap;
use std::collections::BTreeSet;

/// The comparison in the node is that of a derived `Ord` on an enum with a word-sized tag and more than two variants.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OrderKey {
    Perp(u64),
    Spot(u64),
    Third(u64),
    Fourth(u64),
}

pub trait Market {
    fn key(oid: u64) -> OrderKey;
}
pub struct Perp;
pub struct Spot;
impl Market for Perp {
    fn key(oid: u64) -> OrderKey {
        OrderKey::Perp(oid)
    }
}
impl Market for Spot {
    fn key(oid: u64) -> OrderKey {
        OrderKey::Spot(oid)
    }
}

/// Orders of one kind, per user and in total.
#[repr(C)]
pub struct KindCounts {
    pub users: L1Map<User, u64>,
    pub unknown: [u64; 2],
    pub total: u64,
}

/// The fields of the book that the two functions use, at the node's offsets.
#[repr(C)]
pub struct Book {
    pub unknown_0: [u8; 0x968],
    pub stats: IndexMap<User, Stats>,
    pub unknown_1: [u8; 0x48],
    pub removed: L1Map<User, BTreeSet<OrderKey>>,
    pub unknown_2: [u8; 0x20],
    pub kind_ten: KindCounts,
}

impl Book {
    /// Count one order less for the user, and add its key to the user's set.
    #[inline(never)]
    pub fn on_remove<M: Market>(&mut self, user: User, oid: u64, kind: u64) {
        let stats = self.stats.entry(user).or_default();
        if let Some(n) = stats.open.checked_sub(1) {
            stats.open = n;
        }
        if kind == 10 {
            let counts = &mut self.kind_ten;
            if let Some(n) = counts.total.checked_sub(1) {
                counts.total = n;
            }
            if let Entry::Occupied(mut row) = counts.users.entry(user) {
                match row.read(|n| n.checked_sub(1)) {
                    None => {
                        row.remove_entry();
                    }
                    Some(n) => {
                        if n == 0 {
                            row.remove_entry();
                        } else {
                            row.insert(n);
                        }
                    }
                }
            }
        }
        self.removed.entry(user).or_default().insert(M::key(oid));
    }
}

/// The node calls each instance from more than one place.
#[inline(never)]
pub fn perp(book: &mut Book, users: &[User; 2], oid: u64, kind: u64) {
    book.on_remove::<Perp>(users[0], oid, kind);
    if oid > 9 {
        book.on_remove::<Perp>(users[1], oid, kind);
    }
}

#[inline(never)]
pub fn spot(book: &mut Book, users: &[User; 2], oid: u64, kind: u64) {
    book.on_remove::<Spot>(users[0], oid, kind);
    if oid > 9 {
        book.on_remove::<Spot>(users[1], oid, kind);
    }
}
