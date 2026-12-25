//! Probe: Bridge2 vote-tracker MessagePack serializers, written through rmp_serde::to_vec and to_vec_named (unedited rmp-serde 1.3.0).
//! Taken from RE-001-i3917-bridge-vote-tracker-serializers; new are the entry points and the two payloads with an `Address`.
//!
//! Field names name/hsc/i, qst/vts, the QuorumStatus Q/N variants and the L1Map container come
//! from the target; hsc is a unit struct (rmp writes an empty array). The validator-set trackers
//! vote on V = () (the Q payload is written as nil); one withdrawal tracker votes on an impl-serde
//! H256 (written as a 0x-hex string by to_hex_raw), the other on WithdrawalVote. K, A, B and S are stand-ins
//! chosen only for their size: tracker rows are 104 bytes (withdrawal) and 48 bytes (validator
//! set); ValueState rows are 104 bytes (signature) and 32 bytes (unit). Their real types are not
//! identified here.
#![forbid(unsafe_code)]

pub use base::l1_map::*;
pub mod l1_map { pub use base::l1_map::*; }
pub mod bridge {
use serde::Serialize;
use crate::l1_map::L1Map;
#[derive(Serialize)]
pub enum QuorumStatus<V> { Q(V), N }

#[derive(Serialize)]
pub struct ValueState<A, B, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }

#[derive(Serialize)]
pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }

#[derive(Serialize)]
pub struct UniqueKeyState<V, A, B, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }

#[derive(Serialize)]
pub struct NoopHardQuorumPolicy;

#[derive(Serialize)]
pub struct VoteTrackerInner<P, K, V, A, B, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }

}
pub use bridge::*;
use serde::Serialize;
/// The account of a vote value. #115 has it in two forms: the 20 bytes themselves, and (with the feature `address`) inside a newtype
/// that is sent through serialize_newtype_struct with the name `Address`.
#[cfg(not(feature = "address"))]
pub type Account = primitive_types::H160;
#[cfg(feature = "address")]
pub type Account = Address;
#[derive(Serialize)]
pub struct Address(pub primitive_types::H160);
pub fn account(bytes: [u8; 20]) -> Account {
    #[cfg(not(feature = "address"))]
    return primitive_types::H160(bytes);
    #[cfg(feature = "address")]
    Address(primitive_types::H160(bytes))
}

/// Two 104-byte-row and two 48-byte-row instances: four distinct collect_seq callees.
/// Vote value of the other withdrawal tracker: field names destination and usd come from the target.
#[derive(Serialize)]
pub struct WithdrawalVote { pub destination: Account, pub usd: u64 }

/// Vote value of the tracker 0x3685970: field names user and usd come from the target.
#[derive(Serialize)]
pub struct DepositVote { pub user: Account, pub usd: u64 }

/// Two-float hsc of the tracker 0x3685970: field names q and i come from the target; the Rust name is ours.
#[derive(Serialize)]
pub struct HardQuorumPolicy { pub q: f64, pub i: f64 }

pub type Ds = VoteTrackerInner<HardQuorumPolicy, ([u8; 32], [u8; 32]), DepositVote, [u8; 32], [u8; 20], ()>;
pub type Ws = VoteTrackerInner<NoopHardQuorumPolicy, [u8; 32], WithdrawalVote, [u8; 32], [u8; 20], ()>;
pub type Wf = VoteTrackerInner<NoopHardQuorumPolicy, [u8; 32], primitive_types::H256, [u8; 32], [u8; 20], ()>;
pub type Vs = VoteTrackerInner<NoopHardQuorumPolicy, u64, (), [u8; 32], [u8; 20], Sig>;
pub type Vf = VoteTrackerInner<NoopHardQuorumPolicy, u64, (), [u8; 32], [u8; 20], ()>;

pub fn enc<T: Serialize>(t: &T) -> Vec<u8> { rmp_serde::to_vec_named(t).unwrap() }
pub fn enc_c<T: Serialize>(t: &T) -> Vec<u8> { rmp_serde::to_vec(t).unwrap() }

/// The payloads are also written on their own, not only as the vote value of a tracker: #115 calls 0x5afce10 from 0x536c740 and from 0x527f770.
pub fn payloads(user: [u8; 20], usd: u64) -> usize {
    let (a, b) = (WithdrawalVote { destination: account(user), usd }, DepositVote { user: account(user), usd });
    enc(&vec![a]).len() + enc(&vec![b]).len()
}
