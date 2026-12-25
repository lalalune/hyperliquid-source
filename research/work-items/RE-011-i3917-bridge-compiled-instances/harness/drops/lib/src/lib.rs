//! The five vote trackers of the bridge state, and what frees their rows. Project-authored, MIT.
//! The types are those of the readers in RE-001-node115-state-type-drop-glue, without serde.
#![allow(dead_code)]
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::{hint::black_box, ptr::drop_in_place};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct H160([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Hash32([u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct CValidator(H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Validator(Hash32);
/// The hard voters of a tracker without hard voters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserUsd { user: H160, usd: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct WithdrawalVote { destination: H160, usd: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserNonce { u: H160, n: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BridgeEvent { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct EthEventId { b: u64, t: u64, e: BridgeEvent, i: u64, h: Hash32 }
#[derive(Clone, Copy)] pub struct Signature { r: [u64; 4], s: [u64; 4], v: u8 }

/// `base/src/l1_map`: a sorted ring, and a tree above 64 rows.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
/// The decided value of a key, if there is one.
pub enum QuorumStatus<V> { Q(V), N }
pub struct ValueState<A, B, S> { vks: L1Map<A, S>, hvs: L1Map<B, S> }
pub struct UniqueKeyState<V, A, B, S> { qst: QuorumStatus<V>, vts: L1Map<V, ValueState<A, B, S>> }

macro_rules! glue { ($($t:ty),*) => { $( black_box(drop_in_place::<$t> as unsafe fn(*mut $t)); )* } }
/// Drop and both directions of the tree iterator, so that `dying_next` has more than one user.
macro_rules! tree { ($k:ty, $v:ty) => {
    glue!(BTreeMap<$k, $v>, btree_map::IntoIter<$k, $v>);
    black_box(<btree_map::IntoIter<$k, $v> as Iterator>::next as fn(&mut btree_map::IntoIter<$k, $v>) -> Option<($k, $v)>);
    black_box(<btree_map::IntoIter<$k, $v> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<$k, $v>) -> Option<($k, $v)>);
} }
macro_rules! tracker { ($name:ident, $k:ty, $v:ty, $a:ty, $b:ty, $s:ty) => {
    #[inline(never)] pub fn $name() {
        type Votes = ValueState<$a, $b, $s>; type Entry = UniqueKeyState<$v, $a, $b, $s>;
        glue!(($k, Entry), [($k, Entry)], Entry, Option<Entry>, L1Map<$v, Votes>, Votes, ($v, Votes), VecDeque<($k, Entry)>, VecDeque<($v, Votes)>);
        tree!($k, Entry); tree!($v, Votes); tree!($a, $s); tree!($b, $s);
    }
} }
#[cfg(feature = "a")] tracker!(deposit_votes, EthEventId, UserUsd, Validator, CValidator, ());
#[cfg(feature = "b")] tracker!(withdrawal_signatures, UserNonce, WithdrawalVote, Validator, NoVoter, Signature);
#[cfg(feature = "c")] tracker!(withdrawal_finalized_votes, UserNonce, Hash32, Validator, NoVoter, ());
#[cfg(feature = "d")] tracker!(validator_set_signatures, u64, (), Validator, NoVoter, Signature);
#[cfg(feature = "e")] tracker!(validator_set_finalized_votes, u64, (), Validator, NoVoter, ());

pub fn all() {
    #[cfg(feature = "a")] deposit_votes();
    #[cfg(feature = "b")] withdrawal_signatures();
    #[cfg(feature = "c")] withdrawal_finalized_votes();
    #[cfg(feature = "d")] validator_set_signatures();
    #[cfg(feature = "e")] validator_set_finalized_votes();
}
