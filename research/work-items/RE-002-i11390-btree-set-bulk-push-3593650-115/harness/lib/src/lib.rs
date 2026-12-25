#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only: `BTreeSet::from_iter` over a 48-byte key, for the `bulk_push` body at #115 0x3593650.
//! Nothing here is run; `run_all` only takes the address of the instantiation.
use core::hint::black_box;
use std::collections::BTreeSet;

pub mod standin {
    //! Layout-equivalent representative of the key. Field and type names are this packet's words.
    //! The offsets, the comparison order and the niche values are read from the #115 body.

    /// A word tag with two values; the second carries one word. An `Option` of the key uses tag 2.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub enum Kind { Plain, Numbered(u64) }

    /// One word, compared after `Kind`.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Word(pub i64);

    /// 48 bytes: `kind` at +0x00 (tag) and +0x08, `word` at +0x10, `who` at +0x18.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Key { pub who: [u8; 20], pub kind: Kind, pub word: Word }
}

/// The set built from a vector.
#[inline(never)]
pub fn collect<K: Ord + 'static>() {
    black_box(<BTreeSet<K> as FromIterator<K>>::from_iter::<Vec<K>> as fn(Vec<K>) -> BTreeSet<K>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    collect::<standin::Key>();
}
