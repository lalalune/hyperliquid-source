//! Clean-room safe Rust reconstruction of 7 previously unmatched first-party
//! node #115 `exchange` (#3919) FDEs:
//! - `0x59454f0..0x5945520` (48 B): `drop_in_place::<(String, String)>`
//! - `0x2ca5dd0..0x2ca5e2f` (95 B): `drop_in_place::<Option<(String, String, String, String)>>`
//! - `0x2b7c200..0x2b7c2ac` (172 B): `<ExClone43 as Clone>::clone`
//! - `0x2c86d90..0x2c86dea` (90 B): `drop_in_place::<SmallMapIntoIter40>` (CGU 1)
//! - `0x5623aa0..0x5623afa` (90 B): `drop_in_place::<SmallMapIntoIter40>` (CGU 2)
//! - `0x4f2eb40..0x4f2ebec` (172 B): `drop_in_place::<Vec<(u64, Droppable96)>>` (CGU 1)
//! - `0x4f2f830..0x4f2f8dc` (172 B): `drop_in_place::<Vec<(u64, Droppable96)>>` (CGU 2)
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn box_str2(x: (String, String)) -> Box<dyn core::any::Any> {
    Box::new(x)
}

pub fn box_opt_str4(x: Option<(String, String, String, String)>) -> Box<dyn core::any::Any> {
    Box::new(x)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptU64(pub Option<u64>);

#[derive(Debug, PartialEq, Eq)]
pub struct ExClone43 {
    pub c: u8,
    pub a: OptU64,
    pub s: Option<String>,
    pub b: u16,
}

impl Clone for ExClone43 {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            c: self.c.clone(),
            a: self.a.clone(),
            s: self.s.clone(),
            b: self.b.clone(),
        }
    }
}

#[inline(never)]
fn use_clone(x: &ExClone43) -> ExClone43 {
    let r = x.clone();
    black_box(&r);
    r
}

pub enum SmallMapIntoIter40 {
    Large(std::collections::btree_map::IntoIter<u64, [u8; 32]>),
    Small(std::collections::vec_deque::IntoIter<(u64, [u8; 32])>),
}

pub fn box_sm40_iter(m: SmallMapIntoIter40) -> Box<dyn core::any::Any> {
    Box::new(m)
}

#[inline(never)]
pub fn step_btree_iter(
    it: &mut std::collections::btree_map::IntoIter<u64, [u8; 32]>,
) -> Option<(u64, [u8; 32])> {
    it.next()
}

#[inline(never)]
pub fn step_btree_iter2(
    it: &mut std::collections::btree_map::IntoIter<u64, [u8; 32]>,
) -> Option<(u64, [u8; 32])> {
    black_box(&it);
    it.next()
}

pub struct Droppable96 {
    pub data: [u64; 12],
}

impl Drop for Droppable96 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable");
        }
        black_box(&mut self.data);
    }
}

pub fn box_vec_drop104(v: Vec<(u64, Droppable96)>) -> Box<dyn core::any::Any> {
    Box::new(v)
}

fn main() {
    black_box(box_str2 as fn((String, String)) -> Box<dyn core::any::Any>);
    black_box(box_opt_str4 as fn(Option<(String, String, String, String)>) -> Box<dyn core::any::Any>);
    black_box(use_clone as fn(&ExClone43) -> ExClone43);
    black_box(box_sm40_iter as fn(SmallMapIntoIter40) -> Box<dyn core::any::Any>);
    black_box(
        step_btree_iter
            as fn(&mut std::collections::btree_map::IntoIter<u64, [u8; 32]>) -> Option<(u64, [u8; 32])>,
    );
    black_box(
        step_btree_iter2
            as fn(&mut std::collections::btree_map::IntoIter<u64, [u8; 32]>) -> Option<(u64, [u8; 32])>,
    );
    black_box(box_vec_drop104 as fn(Vec<(u64, Droppable96)>) -> Box<dyn core::any::Any>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn ex_clone43_clones_some_empty_and_none() {
        assert_eq!(core::mem::size_of::<ExClone43>(), 48);
        assert_eq!(core::mem::size_of::<(u64, Droppable96)>(), 0x68);
        for s in [None, Some(String::new()), Some("perp-exchange".to_string())] {
            let orig = ExClone43 {
                c: 7,
                a: OptU64(Some(0xdead_beef)),
                s,
                b: 0x1234,
            };
            let cloned = orig.clone();
            assert_eq!(cloned, orig);
        }
    }

    #[test]
    fn drop_glues_clean_up_all_variants() {
        drop(box_str2(("a".to_string(), "b".to_string())));
        drop(box_opt_str4(None));
        drop(box_opt_str4(Some((
            "a".to_string(),
            "".to_string(),
            "c".to_string(),
            "d".to_string(),
        ))));
        let mut vd = VecDeque::new();
        vd.push_back((1u64, [0xaa; 32]));
        drop(box_sm40_iter(SmallMapIntoIter40::Small(vd.into_iter())));
        let mut bt = BTreeMap::new();
        bt.insert(2u64, [0xbb; 32]);
        drop(box_sm40_iter(SmallMapIntoIter40::Large(bt.into_iter())));
        drop(box_vec_drop104(vec![(42, Droppable96 { data: [1; 12] })]));
    }
}
