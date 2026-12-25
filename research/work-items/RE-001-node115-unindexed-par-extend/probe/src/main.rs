//! Independently written probe (MIT, compile-only) for the unindexed branch of rayon's `Vec::par_extend`.
//! `rows104`, `rows32` and `rows56` have the iterator shape, closure size, row size and row drop of node #115
//! 0x3d9cb20, 0x3d9ce70 and 0x3d9e0b0. What the closures compute is a stand-in and is not compared.
//! The other four scans do not match #115; they are part of the codegen-unit split that the three need.
use indexmap::IndexMap;
use rayon::iter::Either;
use rayon::prelude::*;
use std::collections::BTreeMap;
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

#[repr(C)]
pub struct Row104 {
    user: User,
    items: Vec<[u64; 9]>,
    rest: [u64; 7],
}

pub fn rows104(book: &Book, limit: &u64) -> Vec<Row104> {
    book.par_iter()
        .filter_map(|(user, words)| {
            let items: Vec<[u64; 9]> = pairs(words, *limit).iter().map(|p| [p[0]; 9]).collect();
            if items.is_empty() { None } else { Some(Row104 { user: *user, items, rest: [words[1]; 7] }) }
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

pub enum Kept {
    Pairs(Vec<[u64; 2]>),
    Map(BTreeMap<u64, u64>),
}

#[repr(C)]
pub struct RowKept {
    user: User,
    kept: Kept,
}

pub fn rows_kept(book: &Book, limit: &u64) -> Vec<RowKept> {
    book.par_iter()
        .filter_map(|(user, words)| {
            let found = pairs(words, *limit);
            if found.is_empty() {
                return None;
            }
            let kept = if found.len() > 4 { Kept::Map(found.iter().map(|p| (p[0], p[1])).collect()) } else { Kept::Pairs(found) };
            Some(RowKept { user: *user, kept })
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

pub struct Row22 {
    user: User,
    flags: [bool; 2],
}

pub fn rows22(first: &Book, second: &Book, listed: Option<Vec<(&User, &Words)>>, limit: &u64, low: &u64) -> Vec<Row22> {
    let users = match listed {
        None => Either::Left(first.par_iter().chain(second.par_iter())),
        Some(listed) => Either::Right(listed.into_par_iter()),
    };
    users
        .filter_map(|(user, words)| {
            let found = pairs(words, *limit);
            if found.len() > 3 { Some(Row22 { user: *user, flags: [found[0][0] > *low, found[1][0] > *low] }) } else { None }
        })
        .collect()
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
pub struct Row48 {
    user: User,
    items: Vec<[u64; 19]>,
}

pub fn rows48(book: &Book, limit: &u64) -> Vec<Row48> {
    book.par_iter()
        .filter_map(|(user, words)| {
            let items: Vec<[u64; 19]> = pairs(words, *limit).iter().map(|p| [p[1]; 19]).collect();
            if items.is_empty() { None } else { Some(Row48 { user: *user, items }) }
        })
        .collect()
}

fn main() {
    black_box(rows104 as fn(_, _) -> _);
    black_box(rows32 as fn(_, _) -> _);
    black_box(rows_kept as fn(_, _) -> _);
    black_box(rows56 as fn(_, _) -> _);
    black_box(rows22 as fn(_, _, _, _, _) -> _);
    black_box(rows24 as fn(_, _) -> _);
    black_box(rows48 as fn(_, _) -> _);
}
