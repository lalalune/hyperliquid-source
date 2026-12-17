//! Storage layout and callee boundaries for the node #115 step at 0x44d7b10.
//! The logic is bridge::finalize_vote. Nothing here is executed.
#![allow(dead_code)]
use bridge::finalize_vote::*;
use map::Map;
use std::panic::Location;

/// Flat or tree storage, with the tree tag in the niche of the deque capacity.
pub mod map {
    use std::collections::{BTreeMap, VecDeque};
    pub enum Map<K, V> {
        Flat(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    impl<K: Ord, V> Map<K, V> {
        #[inline]
        fn find(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
            rows.binary_search_by(|row| row.0.cmp(key))
        }
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(i) => rows.get(i).map(|row| &row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.get(key),
            }
        }
        #[inline]
        pub fn contains(&self, key: &K) -> bool {
            match self {
                Map::Flat(rows) => Self::find(rows, key).is_ok(),
                Map::Tree(tree) => tree.contains_key(key),
            }
        }
        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            match self {
                Map::Flat(rows) => match rows.binary_search_by(|row| row.0.cmp(&key)) {
                    Ok(i) => Some(std::mem::replace(&mut rows[i].1, value)),
                    Err(i) => {
                        rows.insert(i, (key, value));
                        None
                    }
                },
                Map::Tree(tree) => tree.insert(key, value),
            }
        }
        pub fn remove(&mut self, key: &K) -> Option<V> {
            match self {
                Map::Flat(rows) => match Self::find(rows, key) {
                    Ok(i) => rows.remove(i).map(|row| row.1),
                    Err(_) => None,
                },
                Map::Tree(tree) => tree.remove(key),
            }
        }
    }
}

type Terms = Map<WithdrawalTerms, [u64; 8]>;
#[repr(C)]
pub struct Request {
    head: [u64; 5],
    terms: Terms,
}
#[repr(C)]
pub struct Signatures {
    head: [u64; 3],
    requests: Map<WithdrawalKey, Request>,
}
type Votes = [u64; 29];
type Finished = [u64; 4];
#[repr(C)]
pub struct Owner {
    head: [u64; 16],
    signatures: Signatures,
    votes: Votes,
    finished: Finished,
}
#[repr(C)]
pub struct History {
    head: [u64; 11],
    epoch: u64,
}
pub enum Voter {
    Other([u8; 32]),
    Validator([u8; 32]),
}
/// Only the tag width, the 418 niche, size and alignment are constrained.
#[repr(u16)]
pub enum Failure {
    Payload([u128; 6]) = 0,
    MissingRequest = 0x94,
    AmountOutOfRange(u64) = 0x154,
    Last = 417,
}
/// Three words released by 0x3935fe0.
pub struct Removed([u64; 3]);
impl Drop for Removed {
    #[inline(always)]
    fn drop(&mut self) {
        calls::release(self)
    }
}
type Place = &'static Location<'static>;
type Decision = Option<(WithdrawalKey, [u8; 32])>;

unsafe extern "Rust" {
    safe fn validator(h: &History, signer: &[u8; 20], epoch: u64) -> Result<[u8; 32], Failure>;
}
/// Each native callee stays a separately relocatable direct call.
pub mod calls {
    use super::*;
    macro_rules! op {
        ($name:ident, $out:ty, $($arg:ident: $ty:ty),+) => {
            #[inline(never)]
            pub fn $name($($arg: $ty),+) -> $out {
                unsafe extern "Rust" {
                    #[link_name = concat!("external_", stringify!($name))]
                    safe fn external($($arg: $ty),+) -> $out;
                }
                external($($arg),+)
            }
        };
    }
    op!(vote, Decision, v: &mut Votes, k: &WithdrawalKey, h: &[u8; 32], w: &Voter, s: &History, n: u64);
    op!(signatures, Option<Removed>, v: &mut Signatures, k: WithdrawalKey, n: usize, at: Place);
    op!(votes, Option<Removed>, v: &mut Votes, k: WithdrawalKey, n: usize, at: Place);
    op!(finish, [u64; 3], v: &mut Finished, k: &WithdrawalKey, t: &[u8; 12]);
    op!(release, (), d: &mut Removed);
}
/// The accessor and the first removal are reached across a codegen unit.
pub mod access {
    use super::*;
    pub fn terms(s: &Signatures, key: WithdrawalKey) -> Option<&Terms> {
        s.requests.get(&key).map(|request| &request.terms)
    }
    #[track_caller]
    pub fn discard(s: &mut Signatures, key: WithdrawalKey) {
        calls::signatures(s, key, 1, Location::caller());
    }
    #[no_mangle]
    pub fn access_fill(a: &mut Vec<(WithdrawalKey, WithdrawalTerms)>) {
        a.sort();
        a.dedup();
        a.sort_unstable();
        a.reverse();
    }
}

impl FinalizationStore for Owner {
    type History = History;
    type Time = [u8; 12];
    type Error = Failure;
    type Replaced = [u64; 3];
    #[inline(always)]
    fn amount_out_of_range(amount: u64) -> Failure {
        Failure::AmountOutOfRange(amount)
    }
    #[inline(always)]
    fn missing_request() -> Failure {
        Failure::MissingRequest
    }
    #[inline(always)]
    fn validator(history: &History, signer: &[u8; 20]) -> Result<[u8; 32], Failure> {
        validator(history, signer, history.epoch)
    }
    #[inline(always)]
    fn is_pending(&self, key: WithdrawalKey, terms: WithdrawalTerms) -> bool {
        match access::terms(&self.signatures, key) {
            Some(pending) => pending.contains(&terms),
            None => false,
        }
    }
    #[inline(always)]
    fn vote(&mut self, k: &WithdrawalKey, h: &[u8; 32], v: [u8; 32], s: &History) -> Decision {
        calls::vote(&mut self.votes, k, h, &Voter::Validator(v), s, 1)
    }
    #[inline(always)]
    fn remove_signatures(&mut self, key: &WithdrawalKey) {
        access::discard(&mut self.signatures, *key)
    }
    #[inline(always)]
    fn remove_votes(&mut self, key: &WithdrawalKey) {
        calls::votes(&mut self.votes, *key, 1, Location::caller());
    }
    #[inline(always)]
    fn finish(&mut self, key: &WithdrawalKey, time: &[u8; 12]) -> [u64; 3] {
        calls::finish(&mut self.finished, key, time)
    }
}

#[no_mangle]
pub fn finalize_vote(
    owner: &mut Owner,
    action: &FinalizationAction,
    signer: &[u8; 20],
    history: &History,
    time: &[u8; 12],
) -> Result<Option<[u8; 32]>, Failure> {
    vote_finalized_withdrawal(owner, action, signer, history, time)
}

/// Other callers keep the constant arguments in the callee interfaces.
pub mod dynamic {
    use super::*;
    #[no_mangle]
    pub fn dynamic_signatures(v: &mut Signatures, k: WithdrawalKey, n: usize, at: Place) -> Option<Removed> {
        calls::signatures(v, k, n, at)
    }
    #[no_mangle]
    pub fn dynamic_votes(v: &mut Votes, k: WithdrawalKey, n: usize, at: Place) -> Option<Removed> {
        calls::votes(v, k, n, at)
    }
    #[no_mangle]
    pub fn dynamic_vote(v: &mut Votes, k: &WithdrawalKey, h: &[u8; 32], w: &Voter, s: &History, n: u64) -> Decision {
        calls::vote(v, k, h, w, s, n)
    }
}
/// Further map instances keep generic modules in separate codegen units.
pub mod fill {
    use super::*;
    use std::collections::BTreeMap;
    macro_rules! tree {
        ($($name:ident $k:ty, $v:ty;)*) => {$(
            #[no_mangle]
            pub fn $name(m: &mut BTreeMap<$k, $v>, k: $k, v: $v, w: $v, f: &mut dyn FnMut(&$k, &mut $v)) -> Option<$v> {
                let old = m.insert(k, v);
                for (k, v) in m.iter_mut() { f(k, v) }
                if let Some(x) = m.get_mut(&k) { f(&k, x) }
                for (k, v) in m.range_mut(k..) { f(k, v) }
                m.remove(&k);
                *m.entry(k).or_insert(w) = old?;
                m.retain(|k, v| { f(k, v); true });
                m.pop_first().map(|x| x.1)
            }
        )*};
    }
    tree! {
        tree_key WithdrawalKey, Request; tree_terms WithdrawalTerms, [u64; 8];
        tree_a u64, [u64; 3]; tree_b u32, [u64; 5]; tree_c [u8; 20], [u64; 7];
        tree_d (u64, u64), [u8; 9]; tree_e u16, u64; tree_f i64, [u32; 9];
    }
    macro_rules! both {
        ($($name:ident $k:ty, $v:ty;)*) => {$(
            #[no_mangle]
            pub fn $name(m: &mut Map<$k, $v>, k: $k, v: $v) -> Option<$v> {
                if m.contains(&k) { return m.remove(&k) }
                if m.get(&k).is_some() { m.insert(k, v) } else { None }
            }
        )*};
    }
    both! {
        map_key WithdrawalKey, Request; map_terms WithdrawalTerms, [u64; 8];
        map_a u64, [u64; 3]; map_b u32, [u64; 5]; map_c [u8; 20], [u64; 7];
        map_d (u64, u64), [u8; 9];
    }
}
