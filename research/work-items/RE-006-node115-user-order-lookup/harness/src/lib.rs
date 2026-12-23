//! Order lookup closure of a user's order walk (node 115, 0x2427350).
//! Observed: 0x2427350 is <&mut F as FnMut>::call_mut for the filter_map
//! closure whose iterator 0x233c1b0 (RE-006-node115-user-order-rows) extends
//! a row vector from. It hashes the id with the Fx multiply and rotate-left 20
//! (rustc-hash 2.1.0; 2.1.1 rotates by 26), has the indexmap single-entry fast
//! path, reads a slab of 0x110-byte orders (tag 2 = vacant) and compares the
//! 20-byte user at +0xf8 with a copy made at entry. The copy comes from passing
//! the user by value to Book::user_order.
//! split is a near miss for 0x2427bc0 (297 bytes, 37 differ), kept for the
//! next attempt; it is not claimed.
//! Stand-ins: the names, the order padding, the producer body (it clones a set
//! here), the per-user map and State::size (0x44895f0 in the node).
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
    pub d2: bool,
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

pub struct Row { pub d2: bool, pub b0: u64, pub x: u64, pub e0: u64, pub f0: u64 }

impl Book {
    pub fn user_order(&self, oid: u64, user: User) -> Option<&Order> {
        let i = *self.ids.get(&oid)?;
        match self.slab.get(i)? {
            Entry::Occupied(o) if o.user == user => Some(o),
            _ => None,
        }
    }

    pub fn order(&self, oid: u64) -> Option<&Order> {
        let i = *self.ids.get(&oid)?;
        match self.slab.get(i)? {
            Entry::Occupied(o) => Some(o),
            Entry::Vacant(_) => None,
        }
    }

    #[inline(never)]
    pub fn user_orders(&self, user: &User) -> Option<impl Iterator<Item = &Order> + '_> {
        let set = self.by_user.get(user)?.clone();
        let user = *user;
        Some(set.into_iter().filter_map(move |oid| self.user_order(oid, user)))
    }
}


pub struct State { pub w: [u64; 4] }

impl State {
    #[inline(never)]
    pub fn size(&self, user: &User, asset: u64) -> i64 {
        self.w[(asset as usize + user[3] as usize) & 3] as i64
    }
}

#[inline(never)]
pub fn split(ids: &indexmap::IndexMap<u64, usize, rustc_hash::FxBuildHasher>, slab: &Vec<Entry>, a: &[u64], b: &[u64], asset: &u64, state: &State, user: &User, rest: &mut Vec<u64>) -> Vec<u64> {
    a.iter().chain(b).copied().filter(|&oid| {
        let Some(&i) = ids.get(&oid) else { return false };
        let Some(Entry::Occupied(o)) = slab.get(i) else { return false };
        let side = o.d2;
        let asset = *asset;
        let size = state.size(&{ *user }, asset);
        if size != 0 && !(side ^ (size > 0)) {
            return true;
        }
        rest.push(oid);
        false
    }).collect()
}
