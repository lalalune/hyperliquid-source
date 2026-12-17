//! Storage layout and callee boundaries for 0x3f0e920 and 0x3f0eb10.
//! The logic is bridge::vote_decision. Nothing here is executed.
#![allow(dead_code)]
use bridge::vote_decision::*;
use std::collections::{BTreeMap, VecDeque};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Flat or tree storage, with the tree tag in the niche of the deque capacity.
pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// Rows of 32 bytes.
type First = Map<[u8; 32], ()>;
/// The flat form owns no memory here.
type Second = Map<(), ()>;
pub struct Votes<const N: usize>([u64; N]);
pub struct History([u64; 12]);
pub struct Voter([u8; 33]);
#[derive(Clone, Copy)]
pub struct WithdrawalKey {
    user: [u8; 20],
    nonce: u64,
}
type Epochs = Votes<7>;
type Withdrawals = Votes<29>;
type Hash = [u8; 32];

unsafe extern "Rust" {
    safe fn record_epoch(t: &mut Epochs, k: u64, w: &Voter, h: &History, n: u64) -> Option<(First, Second, ())>;
    safe fn record_withdrawal(
        t: &mut Withdrawals, k: &WithdrawalKey, v: &Hash, w: &Voter, h: &History, n: u64,
    ) -> Option<(First, Second, Hash)>;
}
/// Keeps both recording callees as direct calls.
pub mod calls {
    use super::*;
    #[inline(never)]
    pub fn epoch(t: &mut Epochs, k: u64, w: &Voter, h: &History, n: u64) -> Option<(First, Second, ())> {
        record_epoch(t, k, w, h, n)
    }
    #[inline(never)]
    pub fn withdrawal(
        t: &mut Withdrawals, k: &WithdrawalKey, v: &Hash, w: &Voter, h: &History, n: u64,
    ) -> Option<(First, Second, Hash)> {
        record_withdrawal(t, k, v, w, h, n)
    }
}

impl VoteTable for Epochs {
    type Key = u64;
    type Value = ();
    type Voter = Voter;
    type History = History;
    type First = First;
    type Second = Second;
    #[inline(always)]
    fn record(&mut self, k: &u64, _: &(), w: &Voter, h: &History, n: u64) -> Option<(First, Second, ())> {
        calls::epoch(self, *k, w, h, n)
    }
}
impl VoteTable for Withdrawals {
    type Key = WithdrawalKey;
    type Value = Hash;
    type Voter = Voter;
    type History = History;
    type First = First;
    type Second = Second;
    #[inline(always)]
    fn record(&mut self, k: &WithdrawalKey, v: &Hash, w: &Voter, h: &History, n: u64) -> Option<(First, Second, Hash)> {
        calls::withdrawal(self, k, v, w, h, n)
    }
}

#[no_mangle]
pub fn vote_epoch(t: &mut Epochs, k: u64, w: &Voter, h: &History, n: u64) -> Option<(u64, ())> {
    vote(t, &k, &(), w, h, n)
}
#[no_mangle]
pub fn vote_withdrawal(
    t: &mut Withdrawals, k: &WithdrawalKey, v: &Hash, w: &Voter, h: &History, n: u64,
) -> Option<(WithdrawalKey, Hash)> {
    vote(t, k, v, w, h, n)
}

/// Other users of both tree iterators, which keeps `dying_next` out of line.
pub mod fill {
    use super::*;
    #[no_mangle]
    pub fn fill_first(m: BTreeMap<[u8; 32], ()>, f: &mut dyn FnMut([u8; 32])) {
        for (k, ()) in m {
            f(k)
        }
    }
    #[no_mangle]
    pub fn fill_second(m: BTreeMap<(), ()>, f: &mut dyn FnMut(())) {
        for (k, ()) in m {
            f(k)
        }
    }
}
