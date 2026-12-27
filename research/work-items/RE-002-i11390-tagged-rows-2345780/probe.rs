//! Compile-only layout model of an iterator producing 32-byte tagged rows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
type Key = u64;
type Val = [u64; 8];
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Tag {
    A,
    B,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Row([u64; 3], Tag, [u8; 7]);
const _: () = {
    assert!(std::mem::size_of::<Row>() == 32);
    assert!(std::mem::size_of::<Option<Row>>() == 32);
    assert!(std::mem::offset_of!(Row, 1) == 24);
    assert!(std::mem::offset_of!(Row, 2) == 25);
    assert!(std::mem::size_of::<Rows<Iter<'static, Key, Val>>>() == 72);
};
pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(i) => i.next().map(|(k, v)| (k, v)),
            Self::Tree(i) => i.next(),
        }
    }
}
pub struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    #[inline(never)]
    fn find_map<B, F>(&mut self, f: F) -> Option<B>
    where
        F: FnMut(Self::Item) -> Option<B>,
    {
        self.0.find_map(f)
    }
}
#[no_mangle]
pub fn rows(it: Rows<Iter<Key, Val>>, k: &Key, c: &[u64; 2]) -> Vec<Row> {
    // Only the callback ABI is modeled. The predicate body is outside the claim.
    let state = (k, c);
    let mut it = it;
    let mut test = move |(a, b): (&Key, &Val)| {
        if b.iter().all(|&t| t == state.1[0]) || a == state.0 {
            return None;
        }
        Some(Row(
            [*a, b[1], b[2]],
            if b[3] == 0 { Tag::A } else { Tag::B },
            [0; 7],
        ))
    };
    gather(std::iter::from_fn(move || Some(it.find_map(&mut test)?)))
}

use collector::{gather, Store};
#[cfg(not(whole_copy))]
use std::ptr::addr_of_mut;
use std::ptr::copy_nonoverlapping;

// SAFETY: each branch initializes every field exactly once.
unsafe impl Store for Row {
    #[inline(always)]
    unsafe fn store(&self, dst: *mut Self) {
        // SAFETY: the caller supplies separate, aligned storage for one row.
        unsafe {
            #[cfg(whole_copy)]
            copy_nonoverlapping(self, dst, 1);
            #[cfg(not(whole_copy))]
            {
                copy_nonoverlapping(&self.0, addr_of_mut!((*dst).0), 1);
                #[cfg(early_tag)]
                addr_of_mut!((*dst).1).write(self.1);
                copy_nonoverlapping(&self.2, addr_of_mut!((*dst).2), 1);
                #[cfg(not(early_tag))]
                addr_of_mut!((*dst).1).write(self.1);
            }
        }
    }
}

// Keep an additional collection of the same keys in this codegen unit.
#[no_mangle]
pub fn key_refs(a: &[Key]) -> Vec<&Key> {
    a.iter().collect()
}
