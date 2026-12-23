#![allow(dead_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../RE-010-node115-system-full-balance-identity/harness/l1/src/lib.rs"]
mod risk;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
use indexmap::IndexMap;
use std::collections::BTreeSet;
#[repr(C)]
pub struct Registry {
    deployed: IndexMap<usize, usize>,
    gap: [u8; 0x1b8 - size_of::<IndexMap<usize, usize>>()],
    allowed: BTreeSet<usize>,
}
#[repr(C)]
struct Token {
    prefix: [u8; 80],
    pairs: Vec<usize>,
    rest: [u8; 240],
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
pub struct Context<'a>(
    &'a Registry,
    &'a risk::SpotClearinghouse,
    &'a Meta,
    &'a std::sync::atomic::AtomicUsize,
);
#[repr(C)]
pub struct Input(usize, String);
#[repr(u16)]
pub enum Failure {
    // Only the observed middle variants carry semantic names. Bound the niche and payload.
    First = 0,
    WrongPair = 257,
    Message(&'static str) = 401,
    Last([u64; 29]) = 417,
}
type Reply = Result<(String, usize), Failure>;
#[inline(never)]
fn validate(c: &Context, Input(token, name): Input) -> Reply {
    if !c.0.allowed.contains(&token) {
        return Err(Failure::Message("token is not outcome token"));
    }
    if c.0.deployed.contains_key(&token) {
        return Err(Failure::Message("outcome token already deployed"));
    }
    if !risk::sys_full_3c0bdb0(token as u64, c.1) {
        return Err(Failure::Message("token is not valid"));
    }
    let q = &c.2.token(token).pairs;
    if q.len() > 1
        || (q.len() == 1 && {
            let i = q[0];
            // Check the pair index before reading the quote, preserving the bounds panic.
            if i >= c.2.pairs.len() {
                let _ = c.2.pair(i);
            }
            let quote = c.3.load(std::sync::atomic::Ordering::Relaxed);
            let row = c.2.pair(i);
            row[1] != quote
        })
    {
        std::hint::cold_path();
        return Err(Failure::WrongPair);
    }
    Ok((name, token))
}
pub fn both(c: &Context, [a, b]: [Input; 2]) -> [Reply; 2] {
    [validate(c, a), validate(c, b)]
}
pub fn add(c: &mut Registry, k: usize, v: usize) {
    c.deployed.insert(k, v);
}
pub fn get(c: &Registry, k: usize) -> Option<&usize> {
    c.deployed.get(&k)
}
// A second key width keeps the IndexMap hash and core search out of line.
pub fn aux(m: &mut IndexMap<u32, usize>, k: u32) {
    m.insert(k, 1);
    std::hint::black_box(m.get(&k));
}
#[cfg(test)]
mod controls;
