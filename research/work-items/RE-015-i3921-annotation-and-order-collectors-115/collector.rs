// SPDX-License-Identifier: MIT
//! RE-015 #3921: collector of the tokenConciseAnnotations rows (0x2381930), node #115.
//! From RE-012-info-annotation-path-115/rows.rs; `Cursor::find_map` no longer carries
//! `inline(never)`, which is what made LLVM tuning options necessary there.
//! String and token names model representation. Only the accessed prefix of
//! the source record and the offsets in View and Token are constrained.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::mem::{offset_of, size_of, ManuallyDrop};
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
    head: [u64; 3],
    tokens: Vec<Token>,
    unused: [u64; 3],
    filter: [u64; 4],
    padding: [u8; 0x200],
    index: Store<[u64; 2], u64>,
}
#[repr(transparent)]
struct Annotation(ManuallyDrop<Contents>);
impl Drop for Annotation {
    #[inline(always)]
    fn drop(&mut self) {
        // The wrapper owns the contents. Only Drop consumes them, once.
        unsafe { destroy(self) }
    }
}
// Keep the destruction path out of line and non-unwinding.
#[inline(never)]
unsafe extern "C" fn destroy(a: &mut Annotation) {
    // The wrapper is being destroyed. Drop each live field once in declaration
    // order. A zero-capacity String owns no allocation. Do not access the
    // contents again after releasing their buffers.
    let c = &mut *a.0;
    std::ptr::drop_in_place(&mut c.0);
    if let Some(s) = &mut c.1 {
        if s.capacity() != 0 {
            std::ptr::drop_in_place(s)
        }
    };
    std::ptr::drop_in_place(&mut c.2)
}
use projection::{copy_note, Contents, Source};
type Row = (u64, Annotation);
#[repr(transparent)]
struct TokenId(u64);
struct Rows<'a>(Cursor<'a>, &'a View);
extern "Rust" {
    fn excluded(filter: &[u64; 4], i: usize) -> u8;
}
#[repr(C)]
struct Token {
    head: [u64; 16],
    annotation: Option<Source>,
    tail: [u64; 15],
}
impl<'a> Iterator for Cursor<'a> {
    type Item = (&'a [u64; 2], &'a u64);
    fn find_map<B, F: FnMut(Self::Item) -> Option<B>>(&mut self, mut f: F) -> Option<B> {
        use std::ops::ControlFlow::*;
        match self.try_fold((), |(), x| match f(x) {
            Some(y) => Break(y),
            None => Continue(()),
        }) {
            Break(v) => Some(v),
            Continue(_) => None,
        }
    }
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(s) => s.next().map(|(k, v)| (k, v)),
            Self::Large(t) => t.next(),
        }
    }
}
#[inline(always)]
fn collect(rows: Rows) -> Vec<Row> {
    let view = rows.1;
    rows.0
        .filter_map(move |(_, &id)| {
            // External Rust boundary for the classification byte at view +0x48.
            if unsafe { excluded(&view.filter, id as usize) } != 0 {
                return None;
            }
            let note = view.tokens.get(id as usize).unwrap().annotation.as_ref()?;
            Some((TokenId(id), Annotation(ManuallyDrop::new(copy_note(note)))))
        })
        .map(|(i, a)| (i.0, a))
        .collect()
}
#[no_mangle]
fn read(view: &View) -> Vec<Row> {
    let cursor = match &view.index {
        Store::Small(v) => Cursor::Small(v.iter()),
        Store::Large(t) => Cursor::Large(t.iter()),
    };
    collect(Rows(cursor, view))
}

const _: () = {
    assert!(offset_of!(State, view) == 0x90);
    assert!(offset_of!(View, tokens) == 0x18);
    assert!(offset_of!(View, filter) == 0x48);
    assert!(offset_of!(View, index) == 0x268);
    assert!(size_of::<Token>() == 0x158);
    assert!(offset_of!(Token, annotation) == 0x80);
    assert!(size_of::<Row>() == 80);
    assert!(offset_of!(Row, 1) == 8);
    assert!(size_of::<Cursor>() == 72);
    assert!(size_of::<Rows>() == 80);
};
