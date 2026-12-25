#![allow(unused)]
// Independently written probe (MIT) for the unindexed branch of rayon's `Vec::par_extend`.
// Each scan has the iterator shape, closure size, row size and row drop read from node #115;
// what the closures compute is a stand-in and is not compared.
use indexmap::IndexMap;
use rayon::iter::Either;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
type Words = [u64; 10];
type Book = IndexMap<User, Words>;

/// The pairs of a value above a limit; keeps the folds large enough to stay out of line.
fn pairs(words: &Words, limit: u64) -> Vec<[u64; 2]> {
    words.iter().filter(|w| **w > limit).map(|w| [*w, w.wrapping_mul(limit)]).collect()
}

pub struct Marks<'a> {
    limit: &'a u64,
    low: &'a u64,
    high: &'a u64,
    words: &'a Words,
    more: &'a Words,
}

pub fn rows24(ids: Vec<u64>, m: &Marks) -> Vec<[u64; 3]> {
    let Marks { limit, low, high, words, more } = *m;
    ids.into_par_iter()
        .filter_map(|id| {
            let mut found = pairs(words, *limit);
            found.extend(pairs(more, *low));
            if found.len() > 3 { Some([id, found[2][0].min(*high), found[3][1]]) } else { None }
        })
        .collect()
}

#[repr(C)]
pub struct Row56 {
    user: User,
    words: [u64; 4],
}

pub fn rows56(book: &Book, limit: &u64) -> Vec<Row56> {
    book.par_iter()
        .filter_map(|(user, words)| {
            let found = pairs(words, *limit);
            if found.len() > 3 { Some(Row56 { user: *user, words: [found[0][0], found[1][1], found[2][0], found[3][1]] }) } else { None }
        })
        .collect()
}

#[repr(C)]
pub struct Row32 {
    user: User,
    word: u64,
}

pub fn rows32(book: &Book, limit: &u64) -> Vec<Row32> {
    book.par_iter()
        .filter_map(|(user, words)| {
            let found = pairs(words, *limit);
            if found.len() > 3 { Some(Row32 { user: *user, word: found[2][1] }) } else { None }
        })
        .collect()
}

/// Keeps the alignment argument of the shared Vec growth function a variable.
pub fn grow_bytes(list: &mut Vec<u8>, n: usize) {
    list.reserve(n);
}
fn main() {
    black_box(rows24 as fn(_, _) -> _);
    black_box(rows56 as fn(_, _) -> _);
    black_box(rows32 as fn(_, _) -> _);
    black_box(grow_bytes as fn(_, _));
}
