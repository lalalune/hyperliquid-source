//! Clean-room model of #115 derive(Serialize) bodies of consensus types, monomorphized for
//! serde_json::value::Serializer: RoundJail (0x4ec8170) and OutMsgConcise (0x4ec9510).
//! S1..S6 are unmatched placeholders for other members of the same group. Only built, never run.
use serde::Serialize;


// Payload stand-ins. #115 shows only that each variant is a newtype whose value is passed by
// reference to its own serialize_newtype_variant::<T> instance, and that Block is the dataful
// variant (payload at +0, niche in word 0); the other payloads sit at +8.
#[derive(Serialize)]
pub struct TxT { a: u64, b: u64 }
#[derive(Serialize)]
pub struct BlockT { v: Vec<u64>, r: u64, x: u64 }
#[derive(Serialize)]
pub struct VoteT { r: u64, h: u32 }
#[derive(Serialize)]
pub struct TimeoutT { r: u64 }
#[derive(Serialize)]
pub struct TcT { r: u64, s: u8 }
#[derive(Serialize)]
pub struct HbT { id: u64 }
#[derive(Serialize)]
pub struct HbAckT { id: u32 }

#[derive(Serialize)]
pub struct ClientBlockT { a: u64, b: u64 }
#[derive(Serialize)]
pub struct RpcT { a: u64, b: u64 }
#[derive(Serialize)]
pub struct VoteV { r: u64, s: u64 }
#[derive(Serialize)]
pub struct AckV { r: u64 }
#[derive(Serialize)]
pub enum OutMsgConcise { Block(BlockT), ClientBlock(ClientBlockT), Vote { vote: Box<VoteV>, destination: DestS }, Timeout(TimeoutT), Tc(TcT), Heartbeat(HbT), HeartbeatAck { heartbeat_ack: Box<AckV>, destination: DestS }, Tx(TxT), RpcRequest(RpcT) }
#[derive(Serialize)]
pub enum Dest { All, Node(u64), Many(Vec<u64>) }
#[derive(Serialize)]
pub struct DestS { a: u64, b: u64 }
#[derive(Serialize)]
pub struct Outer2 { id: u64, rj: RoundJail }
#[derive(Serialize)]
pub struct RoundJail { round: u64, round_to_jailed_validators: Box<[(u64, Vec<[u8; 20]>)]> }
#[derive(Serialize)]
pub struct Outer { id: u64, msg: OutMsgConcise }

#[inline(never)]
pub fn j1(m: &Outer) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(7) }

pub fn j3(m: &Outer2) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(5) }
#[derive(Serialize)]
pub struct S1 { round: u64, last_vote_round: u64, last_commit_round: u64, qc_round: u64, jailed_validators: Vec<[u8;20]> }
#[derive(Serialize)]
pub struct S2 { hardfork: u64, round: u64, certified_parent_round: u64, committed_round: u64, block_hash: [u8;32], signers: Vec<[u8;20]> }
#[derive(Serialize)]
pub struct S3 { round: u64, high_qc_round: u64, hardfork: u64, validator_to_attested_round: std::collections::BTreeMap<u64,u64> }
#[derive(Serialize)]
pub struct S4 { prev_round: u64, round: u64, reason: String }
#[derive(Serialize)]
pub struct S5 { validator: [u8;20], round: u64, hardfork: u64, high_qc_round: u64 }
#[derive(Serialize)]
pub struct S6 { proposer: [u8;20], next_proposer: [u8;20], suspect: bool, last_vote_round: u64 }
pub fn k1(m: &S1) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(1) }
pub fn k2(m: &S2) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(2) }
pub fn k3(m: &S3) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(3) }
pub fn k4(m: &S4) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(4) }
pub fn k5(m: &S5) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(5) }
pub fn k6(m: &S6) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(6) }
