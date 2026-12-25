// SPDX-License-Identifier: MIT
//! RE-015 #3921: reader of tokenConciseAnnotations (0x2cfa3f0), node #115. Object only.
//! Copy of RE-012-info-token-annotations-115/notes.rs, built here without LLVM options.
//! The projection and large sort are external. Only the offsets through
//! the index are modeled. The input key's two words have unknown meaning.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
enum Cursor<'a> {
    Small(vec_deque::Iter<'a, ([u64; 2], u64)>),
    Large(btree_map::Iter<'a, [u64; 2], u64>),
}
#[repr(C)]
struct State {
    prefix: [u8; 0x90],
    view: View,
}
#[repr(C)]
struct View {
    prefix: [u8; 0x268],
    index: Store<[u64; 2], u64>,
}
struct Annotation(String, Option<String>, Vec<String>);
type Row = (u64, Annotation);
struct Rows<'a>(Cursor<'a>, &'a View);
const _: () = {
    assert!(std::mem::offset_of!(State, view) == 0x90);
    assert!(std::mem::offset_of!(View, index) == 0x268);
    assert!(std::mem::size_of::<Cursor>() == 72);
    assert!(std::mem::size_of::<Rows>() == 80);
    assert!(std::mem::size_of::<Row>() == 80);
    assert!(std::mem::size_of::<Store<u64, Annotation>>() == 32);
};
extern "Rust" {
    fn large(rows: &mut [Row], token: &&());
    fn project(rows: Rows) -> Vec<Row>;
}
// Keep a local direct call to the separate collector. The bridge itself
// is outside the comparison.
#[inline(never)]
fn collect(rows: Rows) -> Vec<Row> {
    unsafe { project(rows) }
}
#[inline(never)]
fn dedup(v: &mut Vec<Row>) {
    v.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(&mut a.1, &mut b.1);
            true
        } else {
            false
        }
    })
}
#[inline(never)]
fn tree(it: std::vec::IntoIter<Row>) -> BTreeMap<u64, Annotation> {
    it.collect()
}
#[inline(never)]
fn small(v: &mut [Row], start: usize, token: &&()) {
    black_box(token);
    for i in start..v.len() {
        let mut j = i;
        while j > 0 && v[j].0 < v[j - 1].0 {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}
#[inline]
fn sort(v: &mut [Row], token: &()) {
    let cmp = token;
    if v.len() < 2 {
        return;
    }
    std::hint::cold_path();
    if v.len() <= 20 {
        small(v, 1, &cmp)
    } else {
        unsafe { large(v, &cmp) }
    }
}
#[inline]
fn build(v: Vec<Row>) -> Store<u64, Annotation> {
    if v.len() > 64 {
        Store::Large(tree(v.into_iter()))
    } else {
        let mut d = VecDeque::from(v);
        d.shrink_to_fit();
        Store::Small(d)
    }
}
#[no_mangle]
fn read(s: &State) -> Store<u64, Annotation> {
    let view = &s.view;
    let cursor = match &view.index {
        Store::Small(v) => Cursor::Small(v.iter()),
        Store::Large(t) => Cursor::Large(t.iter()),
    };
    let mut v = collect(Rows(cursor, view));
    let token = ();
    sort(&mut v, &token);
    dedup(&mut v);
    // Model a single move out of an intermediate owner.
    std::mem::ManuallyDrop::into_inner(std::mem::ManuallyDrop::new(build(v)))
}
fn main() {
    black_box((
        read as *const (),
        small as *const (),
        VecDeque::<Row>::shrink_to as *const (),
    ));
}
