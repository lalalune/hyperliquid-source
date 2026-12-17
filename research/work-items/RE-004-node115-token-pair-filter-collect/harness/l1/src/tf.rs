//! RE-004 clean-room model of node 115 FDE 0x5b85800 (501 B): the Vec::from_iter instance behind
//! a filter over 0x120-byte items whose token index (+0x110) selects a 32-byte token record; an item is
//! kept when the record first or second word equals the query (l1/src/spot_meta.rs:590:25 bounds check).
//! Names are inferred; offsets, control flow, allocation size and call targets are observed.
use std::hint::black_box;

#[repr(C)]
pub struct Tok { pub id: u64, pub key: u64, pub rest: [u64; 2] }

pub struct Toks { pub toks: Vec<Tok> }

impl Toks {
    pub fn tok(&self, i: usize) -> &Tok { &self.toks[i] }
}

#[repr(C)]
pub struct Item { pub pad: [u64; 34], pub tok: usize, pub pad2: u64 }

#[inline(never)]
pub fn items_with_token<'a>(t: &Toks, items: &'a [Item], q: &u64) -> Vec<(usize, &'a Item)> {
    items.iter().filter(|it| [t.tok(it.tok).id, t.tok(it.tok).key].contains(q)).map(|it| (it.tok, it)).collect()
}

pub fn anchor_tf(t: &Toks, items: &[Item]) {
    black_box(items_with_token(t, black_box(items), &black_box(3)));
}
