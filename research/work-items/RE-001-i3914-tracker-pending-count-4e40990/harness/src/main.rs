//! How many open votes a signer holds in a signature tracker. Equals the complete node #115 function 0x4e40990
//! outside relocation fields. Independent source; names are ours.
use base::{Address, Digest, L1Map, SatSum};
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct J;
#[inline(always)]
fn fl(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = fl(l);
        if f == 0 {
            base::je_malloc(l.size())
        } else {
            base::je_mallocx(l.size(), f)
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        base::je_sdallocx(p, l.size(), fl(l))
    }
}
#[global_allocator]
static G: J = J;

pub enum Signer<A, B> {
    First(A),
    Second(B),
}
/// The votes for one value: one map per kind of signer.
pub struct Votes<A, B, V> {
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}
impl<A: Ord, B: Ord, V> Votes<A, B, V> {
    fn contains(&self, s: &Signer<A, B>) -> bool {
        match s {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }
    }
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: L1Map<D, Votes<A, B, V>>,
}
impl<D, A, B, V> Record<D, A, B, V> {
    fn done(&self) -> Option<&D> {
        match &self.status {
            Status::Done(d) => Some(d),
            Status::Open => None,
        }
    }
}

pub mod tally {
    use super::*;
    /// Votes of `signer` for values other than the agreed one, over all records.
    pub fn count<K, D: Ord, A: Ord, B: Ord, V>(map: &L1Map<K, Record<D, A, B, V>>, signer: &Signer<A, B>) -> usize {
        map.iter()
            .map(|(_, r)| r)
            .map(|r| {
                let done = r.done();
                r.votes
                    .iter()
                    .filter(|(d, v)| done != Some(*d) && v.contains(signer))
                    .count()
            })
            .sat_sum()
    }
}

#[derive(Clone, Copy)]
pub struct Signature(pub [u64; 9]);
type HashVotes = L1Map<u64, Record<Digest, Digest, Address, Signature>>;

#[no_mangle]
#[inline(never)]
fn cnt(m: &HashVotes, s: &Signer<Digest, Address>) -> usize {
    tally::count(m, s)
}
/// Build device: an ordinary large method of the map crate, so that rustc does not merge its codegen unit.
#[no_mangle]
#[inline(never)]
fn pu(a: &L1Map<Digest, Signature>, x: &mut [u64; 32]) {
    a.pad(x)
}
fn main() {
    black_box((cnt as *const (), pu as *const ()));
}
