//! Drop of a vector of rows, each with a set of names and a list of entries (0x2327610). Compiled only, never linked or run.
use std::collections::{BTreeMap, BTreeSet};

#[global_allocator]
static ALLOCATOR: jem_alloc::JemAlloc = jem_alloc::JemAlloc;

pub struct Entry {
    pub name: String,
    #[cfg(not(neg_two_names))]
    pub rest: [u64; 3],
    #[cfg(neg_two_names)]
    pub other: String,
}

pub struct Row {
    pub key: u64,
    pub names: BTreeSet<String>,
    pub entries: Vec<Entry>,
}

#[inline(never)]
pub fn drop_rows(rows: Vec<Row>) {
    drop(rows)
}
#[inline(never)]
pub fn drop_boxed(rows: Box<(Vec<Row>, u64)>) {
    drop(rows)
}

// Everything below only gives the called functions the further callers that a whole program has:
// they decide how the compiler groups the `alloc` modules into codegen units.

/// Another map that is read and dropped.
#[inline(never)]
pub fn sum(map: BTreeMap<u8, u32>) -> u64 {
    map.into_iter().map(|(k, v)| k as u64 + v as u64).sum()
}

/// Plain vector code.
#[cfg(not(neg_no_vector_code))]
#[inline(never)]
pub fn grow(a: &mut Vec<u32>, b: &mut Vec<String>, s: String) {
    a.push(s.len() as u32);
    b.push(s);
}
#[cfg(not(neg_no_vector_code))]
#[inline(never)]
pub fn trim(a: &mut Vec<u32>, b: &mut Vec<String>) {
    a.retain(|x| *x > 3);
    b.retain(|x| x.len() > 3);
}

/// Plain code of the crate root and of a second module.
#[inline(never)]
fn mix(v: &[u64]) -> u64 {
    let mut s = 3;
    for (i, w) in v.windows(3).enumerate() {
        if w[0] > 11 { s ^= w[1] + i as u64 } else if w[1] < w[2] { s += w[2] - w[1] } else { s = s.rotate_left(7) ^ w[0] }
    }
    v.chunks(5).fold(s, |s, c| s ^ c.iter().fold(11, |a, x| (a ^ *x).wrapping_mul(3)))
}
#[inline(never)]
pub fn check(v: &[u64]) -> u64 {
    mix(v) ^ 1
}
pub mod side {
    #[inline(never)]
    pub fn mix(v: &[u32]) -> u32 {
        let mut s = 3;
        for w in v.windows(2) {
            if w[0] > w[1] { s ^= w[0] - w[1] } else { s = s.rotate_left(5) ^ w[1] }
        }
        s
    }
}
