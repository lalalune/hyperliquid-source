// SPDX-License-Identifier: MIT
// RE-001 #3914. Collection skeleton from RE-001-i3914-115-36931e0.
#[allow(dead_code)]
mod valuation;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use valuation::*;
type Key = usize;
type Small = Position;
#[repr(C)]
pub struct Large(Reserve, [std::mem::MaybeUninit<u64>; 6]);
pub enum Map<V> {
    Tree(BTreeMap<Key, V>),
    Ring(VecDeque<(Key, V)>),
}
enum Rows<'a> {
    Tree(btree_map::Iter<'a, Key, Large>),
    Ring(vec_deque::Iter<'a, (Key, Large)>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Large);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => step(t),
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}
extern "Rust" {
    #[cold]
    #[track_caller]
    fn report(code: usize);
}
#[no_mangle]
pub fn join(a: &Map<Small>, b: &Map<Large>, x: &Ledger, y: &Books) -> i64 {
    let rows = match b {
        Map::Tree(t) => Rows::Tree(t.iter()),
        Map::Ring(r) => Rows::Ring(r.iter()),
    };
    let mut state = 0i64;
    for (&k, v) in rows {
        let hit = match a {
            Map::Tree(t) => t.get(&k),
            Map::Ring(r) => search(r, &k).ok().and_then(|i| r.get(i)).map(|p| &p.1),
        };
        if let Some(s) = hit {
            let (first, second) = values(&Env {
                position: s,
                reserve: &v.0,
                ledger: x,
                token: &k,
                books: y,
            });
            if let (Ok(b), Ok(a)) = (second, first) {
                let delta = signed(b) - signed(a);
                state = state.checked_add(delta).unwrap_or_else(|| {
                    // Object-only diagnostic declaration. No runtime implementation.
                    unsafe { report(0) };
                    state.saturating_add(delta)
                });
            }
        }
    }
    state
}
#[inline(never)]
fn step<'a>(t: &mut btree_map::Iter<'a, Key, Large>) -> Option<(&'a Key, &'a Large)> {
    t.next()
}
#[inline(never)]
fn search(r: &VecDeque<(Key, Small)>, k: &Key) -> Result<usize, usize> {
    r.binary_search_by(|p| p.0.cmp(k))
}

fn signed(x: u64) -> i64 {
    i64::try_from(x).unwrap()
}
