// SPDX-License-Identifier: MIT
//! RE-004 node #115 withdrawal position selection, 0x4478670.
#![allow(dead_code)]
use std::{
    collections::{btree_map, vec_deque, BTreeMap, VecDeque},
    sync::LazyLock,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(PartialEq, Eq, Ord, PartialOrd)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
#[repr(C)]
struct Pos {
    prefix: [u64; 2],
    size: i64,
    rest: [u64; 5],
}
#[derive(Default)]
#[repr(C)]
struct User {
    map: Rows,
    gap: [u64; 11],
}
#[repr(C)]
pub struct Owner {
    gap: [u64; 12],
    map: indexmap::IndexMap<Address, User>,
}
enum Rows {
    Ring(VecDeque<(usize, Pos)>),
    Tree(BTreeMap<usize, Pos>),
}
impl Default for Rows {
    fn default() -> Self {
        Rows::Ring(VecDeque::new())
    }
}
enum Iter<'a> {
    Ring(vec_deque::Iter<'a, (usize, Pos)>),
    Tree(btree_map::Iter<'a, usize, Pos>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a usize, &'a Pos);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => tree_next(t),
            Self::Ring(v) => v.next().map(|(k, p)| (k, p)),
        }
    }
}
// As in the referral-volume probe, separate the public traversal from its storage.
struct View<'a>(Iter<'a>);
impl<'a> Iterator for View<'a> {
    type Item = <Iter<'a> as Iterator>::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
fn positions(r: &Rows) -> View<'_> {
    View(match r {
        Rows::Tree(t) => Iter::Tree(t.iter()),
        Rows::Ring(v) => Iter::Ring(v.iter()),
    })
}
static DEFAULT: LazyLock<User> = LazyLock::new(User::default);
#[inline(never)]
fn lookup<'a>(m: &'a indexmap::IndexMap<Address, User>, k: &Address) -> Option<&'a User> {
    m.get(k)
}
use output::Entry;
#[no_mangle]
pub fn ratio(o: &Owner, k: &Address, r: f64) -> Option<Vec<Entry>> {
    if r <= 0.0 || r >= 1.0 {
        return None;
    }
    let mut entries = Vec::new();
    let user = lookup(&o.map, k).unwrap_or(&DEFAULT);
    for (&asset, pos) in positions(&user.map) {
        let x = hl_num::finite_clamp(pos.size as f64 * r, i64::MIN as f64, i64::MAX as f64) as i64;
        let qty = x.unsigned_abs();
        let side = match x.signum() as i8 {
            0 => continue,
            1 => true,
            _ => false,
        };
        entries.push(Entry(asset, side, qty));
    }
    Some(entries)
}
#[inline(never)]
fn tree_next<'a>(it: &mut btree_map::Iter<'a, usize, Pos>) -> Option<(&'a usize, &'a Pos)> {
    it.next()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> Address {
        Address([3; 20])
    }
    fn state(rows: Rows) -> Owner {
        let mut map = indexmap::IndexMap::new();
        map.insert(
            key(),
            User {
                map: rows,
                gap: [0; 11],
            },
        );
        Owner { gap: [0; 12], map }
    }
    fn pos(size: i64) -> Pos {
        Pos {
            prefix: [99; 2],
            size,
            rest: [98; 5],
        }
    }
    #[test]
    fn projections() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Owner, map), 96);
        assert_eq!(size_of::<User>(), 120);
        assert_eq!(size_of::<(usize, Pos)>(), 72);
        assert_eq!(offset_of!(Pos, size), 16);
        assert_eq!(
            (
                size_of::<Entry>(),
                offset_of!(Entry, 1),
                offset_of!(Entry, 2)
            ),
            (24, 8, 16)
        );
    }
    #[test]
    fn excluded() {
        let s = state(Rows::default());
        for r in [0., -0., -1., 1., 1.01, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(ratio(&s, &key(), r), None)
        }
    }
    #[test]
    fn empty_outputs() {
        let s = state(Rows::Tree([(0, pos(12))].into()));
        assert_eq!(ratio(&s, &Address([0; 20]), 0.5), Some(vec![]));
        for r in [f64::NAN, f64::from_bits(1)] {
            assert_eq!(ratio(&s, &key(), r), Some(vec![]))
        }
        assert_eq!(
            ratio(&state(Rows::Tree(BTreeMap::new())), &key(), 0.5),
            Some(vec![])
        );
    }
    #[test]
    fn scaled() {
        let s = state(Rows::Tree(
            [
                (8, pos(-5)),
                (3, pos(9)),
                (2, pos(1)),
                (7, pos(-1)),
                (4, pos(0)),
            ]
            .into(),
        ));
        assert_eq!(
            ratio(&s, &key(), 0.5),
            Some(vec![Entry(3, true, 4), Entry(8, false, 2)])
        );
    }
    #[test]
    fn ring() {
        let mut q = VecDeque::with_capacity(4);
        for i in 0..4 {
            q.push_back((i, pos(7)))
        }
        q.pop_front();
        q.push_back((5, pos(-8)));
        assert!(!q.as_slices().1.is_empty());
        assert_eq!(
            ratio(&state(Rows::Ring(q)), &key(), 0.25),
            Some(vec![
                Entry(1, true, 1),
                Entry(2, true, 1),
                Entry(3, true, 1),
                Entry(5, false, 2)
            ])
        );
    }
    #[test]
    fn limits() {
        let s = state(Rows::Tree(
            (0..36)
                .rev()
                .map(|i| (i, pos(if i == 0 { i64::MIN } else { i64::MAX })))
                .collect(),
        ));
        let entries = ratio(&s, &key(), 1f64.next_down()).unwrap();
        assert_eq!(entries.len(), 36);
        for (i, e) in entries.into_iter().enumerate() {
            assert_eq!(e, Entry(i, i != 0, (1u64 << 63) - 1024))
        }
    }
}
