//! Handler that adds a validator's vote and runs the follow-up when the vote completes an entry.
#![allow(dead_code, improper_ctypes)]
mod types;
use std::collections::BTreeSet;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The recording router passes a state with one field that is 0xb70 bytes longer.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
pub type Votes = [u64; 0x43];
pub type Vote = [u64; 8];
pub type Keys = [u64; 12];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);
#[repr(C)]
pub struct Signer {
    pub hash: Option<[u8; 32]>,
    pub user: Option<User>,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind { A, B, C, D, E, F }
#[repr(C)]
pub struct Entry {
    words: [u64; 7],
    kind: Kind,
    rest: [u8; 7],
}
pub type Tail = [u8; 32];
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub now: Time,
    p1: [u8; 0xb34 + LONGER],
    pub votes: Votes,
    pub validators: BTreeSet<User>,
    p2: [u8; 0x3138],
    pub keys: Keys,
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, now) == 0x60 && at!(State, votes) == 0xba0 + LONGER);
    assert!(at!(State, validators) == 0xdb8 + LONGER && at!(State, keys) == 0x3f08 + LONGER);
    assert!(size_of::<Signer>() == 54 && size_of::<Entry>() == 64 && size_of::<Check>() == 112);
};

unsafe extern "Rust" {
    fn add(votes: &mut Votes, v: &Vote, signer: &Signer, keys: &Keys, validators: &&BTreeSet<User>, now: Time)
        -> Result<Option<(Entry, Tail)>, Error>;
}
/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn finish(s: &mut State, mut entry: Entry, mut tail: Tail, now: &Time) {
    b((s, &mut entry, &mut tail, now));
}

pub fn vote(v: &Vote, caller: &User, s: &mut State) -> Reply {
    if !s.validators.contains(caller) {
        return Err(Error::NotValidator);
    }
    let mut run = || -> Check {
        let signer = Signer { hash: None, user: Some(*caller) };
        let now = s.now;
        let validators = &s.validators;
        if let Some((entry, tail)) = unsafe { add(&mut s.votes, v, &signer, &s.keys, &validators, s.now) }? {
            finish(s, entry, tail, &now);
        }
        Ok(())
    };
    run()?;
    Ok(Resp::Done)
}

/// Other instances of the std search code, so that each keeps its own codegen unit.
mod others {
    use super::*;
    #[inline(never)]
    pub fn has<const N: usize>(t: &BTreeSet<[u8; N]>, k: &[u8; N]) -> bool { t.contains(k) }
}
macro_rules! instances { ($($n:literal)*) => { $( b(others::has::<$n> as *const ()); )* } }

fn main() {
    b(vote as *const ());
    instances!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 21 22 23 24 25 26 27 28 29 30);
}
