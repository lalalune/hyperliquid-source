//! Reviewer probe: drop glue of std-only tuples with the field layout of a hash set of fixed-size
//! keys plus a OnceLock<Vec<[u8; 256]>>. The set's second parameter is a plain u64: drop glue
//! places no BuildHasher bound on it.
#![forbid(unsafe_code)]
use std::collections::HashSet;
use std::hint::black_box;
use std::sync::OnceLock;

pub type Fs32 = (HashSet<[u8; 32], u64>, OnceLock<Vec<[u8; 256]>>);
pub type Fs20 = (HashSet<[u8; 20], u64>, OnceLock<Vec<[u8; 256]>>);
pub type Topics = [Fs32; 4];
pub type Flt = (Option<[u64; 4]>, Fs20, Topics);

#[inline(never)]
pub fn mk32(n: u64) -> Fs32 {
    black_box((HashSet::with_hasher(n), OnceLock::new()))
}

#[inline(never)]
pub fn mk20(n: u64) -> Fs20 {
    black_box((HashSet::with_hasher(n), OnceLock::new()))
}

#[inline(never)]
pub fn mkflt(n: u64) -> Flt {
    black_box((Some([n; 4]), mk20(n), [mk32(n), mk32(n + 1), mk32(n + 2), mk32(n + 3)]))
}

#[inline(never)]
pub fn drop_vec(v: Vec<Flt>) -> usize {
    let n = v.len();
    drop(v);
    n
}

#[inline(never)]
pub fn drop_res(r: Result<Flt, std::io::Error>) -> bool {
    let ok = r.is_ok();
    drop(r);
    ok
}

#[inline(never)]
pub fn drop_topics(t: Vec<Topics>) -> usize {
    let n = t.len();
    drop(t);
    n
}

#[inline(never)]
pub fn drop_sets(t: Vec<Fs32>, u: Vec<Fs20>) -> usize {
    let n = t.len() + u.len();
    drop(t);
    drop(u);
    n
}

pub fn run(n: usize) -> usize {
    let n = n as u64;
    let mut t = drop_vec(vec![mkflt(n), mkflt(n + 1)]);
    t += drop_res(Ok(mkflt(n))) as usize;
    t += drop_res(Err(std::io::Error::other("e"))) as usize;
    t += drop_topics(vec![[mk32(n), mk32(n), mk32(n), mk32(n)]]);
    t += drop_sets(vec![mk32(n)], vec![mk20(n)]);
    t
}
