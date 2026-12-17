//! Probe: Bridge2 vote-tracker MessagePack serializers (VoteTrackerInner, rmp-serde 1.3.0).
//!
//! Field names name/hsc/i and the L1Map container come from the target; hsc is a unit struct
//! (rmp writes an empty array). K and V are stand-ins chosen only for their size: the tracker
//! row (K, UniqueKeyState<V>) is 104 bytes for the withdrawal trackers and 48 bytes for the
//! validator-set trackers. Their real types are not identified here.
#![forbid(unsafe_code)]

pub use base::l1_map::*;
pub mod l1_map { pub use base::l1_map::*; }
pub mod bridge {
use serde::Serialize;
use crate::l1_map::L1Map;
#[derive(Serialize)]
pub enum QuorumStatus<V> { Q(V), N }

#[derive(Serialize)]
pub struct UniqueKeyState<V> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ()> }

#[derive(Serialize)]
pub struct NoopHardQuorumPolicy;

#[derive(Serialize)]
pub struct VoteTrackerInner<P, K, V> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V>> }

}
pub use bridge::*;
use serde::Serialize;
/// Two 104-byte-row and two 48-byte-row instances: four distinct collect_seq callees.
pub type Ws = VoteTrackerInner<NoopHardQuorumPolicy, [u8; 32], ([u8; 20], u64)>;
pub type Wf = VoteTrackerInner<NoopHardQuorumPolicy, [u8; 32], (u64, [u8; 20])>;
pub type Vs = VoteTrackerInner<NoopHardQuorumPolicy, u64, u32>;
pub type Vf = VoteTrackerInner<NoopHardQuorumPolicy, u64, i32>;

pub fn enc<T: Serialize>(t: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp_serde::encode::write_named(&mut buf, t).unwrap();
    buf
}
pub fn enc_c<T: Serialize>(t: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp_serde::encode::write(&mut buf, t).unwrap();
    buf
}
