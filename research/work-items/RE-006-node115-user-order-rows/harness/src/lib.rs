//! A user's resting orders as rows (node 115, 0x233c1b0).
//! Observed: the producer (0x23e0a30 in the node) returns a consuming walk of a
//! set of order ids with a lookup closure capturing the book and the user
//! address; the lookup (0x2427350) reads an IndexMap<u64, usize> with the Fx
//! hasher, a slab of 0x110-byte orders (tag 2 = vacant) and compares the user
//! at +0xf8. Order fields read by the row: +0xb0, +0xd2, +0xe0, +0xf0.
//! Stand-ins: the names, the order padding, the producer body (it clones a set
//! here) and the per-user map.
#![allow(dead_code)]
use std::collections::{BTreeSet, HashMap};

pub type User = [u8; 20];

#[repr(u32)]
pub enum Kind { A, B }

#[repr(C)]
pub struct Order {
    pub kind: Kind,
    pub p0: [u32; 43],
    pub b0: u64,
    pub p1: [u64; 3],
    pub p2: u16,
    pub d2: u8,
    pub p3: [u8; 13],
    pub e0: u64,
    pub p4: u64,
    pub f0: u64,
    pub user: User,
    pub p5: u32,
}

pub enum Entry { Vacant(usize), Occupied(Order) }

#[repr(C)]
pub struct Book {
    pub ids: indexmap::IndexMap<u64, usize, rustc_hash::FxBuildHasher>,
    pub pad: [u64; 9],
    pub slab: Vec<Entry>,
    pub by_user: HashMap<User, BTreeSet<u64>>,
}

#[repr(C)]
pub struct Item { pub p: [u64; 34], pub x: u64, pub q: u64 }

pub struct Row { pub d2: u8, pub b0: u64, pub x: u64, pub e0: u64, pub f0: u64 }

impl Book {
    #[inline(never)]
    pub fn user_orders(&self, user: &User) -> Option<impl Iterator<Item = &Order> + '_> {
        let set = self.by_user.get(user)?.clone();
        let user = *user;
        Some(set.into_iter().filter_map(move |oid| {
            let i = *self.ids.get(&oid)?;
            match self.slab.get(i)? {
                Entry::Occupied(o) if o.user == user => Some(o),
                _ => None,
            }
        }))
    }
}

