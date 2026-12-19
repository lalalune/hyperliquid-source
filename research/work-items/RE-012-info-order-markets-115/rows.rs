// SPDX-License-Identifier: MIT
//! Market-level openOrders cursor construction. Based on the MIT
//! RE-006-i3915-book-user-iterator state and lookup projection.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
pub enum Map {
    Small(VecDeque<(u64, Row)>),
    Tree(BTreeMap<u64, Row>),
}
// A secondary entry has a u64 key followed by 216 opaque bytes.
// The shape of the rest of a secondary entry is a hypothesis.
pub struct Row(pub [u64; 27]);
#[cfg(control)]
type Active = std::collections::BTreeSet<usize>;
#[cfg(not(control))]
type Active = BTreeMap<usize, ()>;
pub struct State(pub Active, pub VecDeque<u64>, pub Map);

type User = [u8; 20];
pub enum Index {
    Small(VecDeque<(User, State)>),
    Tree(BTreeMap<User, State>),
}
#[repr(C)]
pub struct Book {
    prefix: [u64; 29],
    users: Index,
    tail: [u64; 3],
}
mod lookup {
    use super::*;
    pub fn get<'a>(b: &'a Book, user: &User) -> Option<&'a State> {
        match &b.users {
            Index::Tree(t) => t.get(user),
            Index::Small(d) => search(d, user).ok().and_then(|i| d.get(i)).map(|(_, v)| v),
        }
    }
    #[inline(never)]
    fn search(d: &VecDeque<(User, State)>, u: &User) -> Result<usize, usize> {
        d.binary_search_by(|(k, _)| k.cmp(u))
    }
}
use std::collections::{btree_map, vec_deque};
enum Trigger<'a> {
    Tree(btree_map::Iter<'a, u64, Row>),
    Small(vec_deque::Iter<'a, (u64, Row)>),
}
#[cfg(control)]
type Cursor<'a> = std::collections::btree_set::Iter<'a, usize>;
#[cfg(not(control))]
type Cursor<'a> = btree_map::Iter<'a, usize, ()>;
struct Live<'a>(Cursor<'a>, &'a Book, &'a Dex);

#[repr(C)]
struct Orders<'a> {
    active: Option<Live<'a>>,
    triggers: Option<Trigger<'a>>,
    ctx: Option<(&'a Book, &'a User, &'a Dex)>,
}
#[repr(C, align(8))]
pub struct Order([u8; 168]);
#[repr(C)]
pub struct Dex([u64; 162]);
// Separate unlinked boundaries. Neither collector is implemented here.
macro_rules! projection {
    ($name:ident, $collector:ident, $external:ident) => {
        #[inline(never)]
        fn $collector(it: Orders<'_>) -> Vec<Order> {
            extern "Rust" {
                fn $external(it: Orders<'_>) -> Vec<Order>;
            }
            unsafe { $external(it) }
        }
        #[no_mangle]
        pub fn $name(b: &Book, user: User, d: &Dex) -> Vec<Order> {
            lookup::get(b, &user).map_or_else(Vec::new, |s| {
                let mut it = Orders {
                    active: None,
                    triggers: Some(match &s.2 {
                        Map::Tree(t) => Trigger::Tree(t.iter()),
                        Map::Small(q) => Trigger::Small(q.iter()),
                    }),
                    ctx: None,
                };
                let live = s.0.iter();
                it.ctx = Some((b, &user, d));
                it.active = Some(Live(live, b, d));
                $collector(it)
            })
        }
    };
}
projection!(perp, collect_perp, project_perp);
projection!(spot, collect_spot, project_spot);
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Book>() == 288 && offset_of!(Book, users) == 232);
    assert!(size_of::<State>() == 88 && offset_of!(State, 0) == 64 && offset_of!(State, 2) == 32);
    assert!(size_of::<(User, State)>() == 112 && offset_of!((User, State), 1) == 24);
    assert!(size_of::<(u64, Row)>() == 224);
    assert!(
        size_of::<Orders>() == 184
            && offset_of!(Orders, triggers) == 88
            && offset_of!(Orders, ctx) == 160
    );
};
