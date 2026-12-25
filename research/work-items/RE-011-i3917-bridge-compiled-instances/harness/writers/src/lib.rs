//! The keyed vote states that rmp-serde writes, one per user in the node. Project-authored, MIT.
//! Field names come from the target. Validators are 32-byte hashes, consensus validators 20-byte addresses, both written by impl-serde.
#![forbid(unsafe_code)]
pub use base::l1_map::*;
use primitive_types::{H160, H256, U256};
use serde::Serialize;

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)] pub struct Validator(pub H256);
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)] pub struct CValidator(pub H160);
/// The hard voters of a tracker without hard voters.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(Serialize)] pub struct Signature { pub r: U256, pub s: U256, pub v: u64 }

#[derive(Serialize)] pub enum QuorumStatus<V> { Q(V), N }
#[derive(Serialize)] pub struct ValueState<A, B, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }
#[derive(Serialize)] pub struct UniqueKeyState<V, A, B, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }
#[derive(Serialize)] pub struct VoteTrackerInner<P, K, V, A, B, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
/// Policies of the trackers: without fields, and with two fractions.
#[derive(Serialize)] pub struct ColdHardQuorumPolicy;
#[derive(Serialize)] pub struct HardQuorum { pub q: f64, pub i: f64 }

#[derive(Serialize)] pub struct WithdrawalVote { pub destination: H160, pub usd: u64 }
/// The nonce is a type of its own: with a plain `u64` the writer reads it before its key and has another length (RE-011-i3917-bridge-withdrawal-key).
#[derive(Serialize)] pub struct Nonce(pub u64);
#[derive(Serialize)] pub struct UserAndNonce { #[serde(rename = "u")] pub user: H160, #[serde(rename = "n")] pub nonce: Nonce }
#[derive(Serialize)] pub struct L1Hash(pub H256);
#[derive(Serialize)] pub struct AbciDigest(pub H256);

/// `Bridge2::withdrawal_signatures`, `withdrawal_finalized_votes`, `validator_set_signatures`, `validator_set_finalized_votes`.
pub type WithdrawalSignatures = VoteTrackerInner<ColdHardQuorumPolicy, UserAndNonce, WithdrawalVote, Validator, NoVoter, Signature>;
pub type WithdrawalFinalized = VoteTrackerInner<ColdHardQuorumPolicy, UserAndNonce, H256, Validator, NoVoter, ()>;
pub type SetSignatures = VoteTrackerInner<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature>;
pub type SetFinalized = VoteTrackerInner<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()>;
/// The two block hash trackers of the ABCI state.
pub type L1HashSignatures = VoteTrackerInner<HardQuorum, u64, L1Hash, Validator, CValidator, Signature>;
pub type AppHashSignatures = VoteTrackerInner<HardQuorum, u64, AbciDigest, Validator, CValidator, Signature>;
/// One decision without a key: the vote of an epoch.
pub type EpochVote = VoteTrackerInner<HardQuorum, (), (), CValidator, CValidator, ()>;

/// The node writes these records through rmp-serde's own byte-vector functions: the writer type is its FallibleWriter.
pub fn enc<T: Serialize>(t: &T) -> Vec<u8> { rmp_serde::to_vec_named(t).unwrap() }
pub fn enc_c<T: Serialize>(t: &T) -> Vec<u8> { rmp_serde::to_vec(t).unwrap() }
