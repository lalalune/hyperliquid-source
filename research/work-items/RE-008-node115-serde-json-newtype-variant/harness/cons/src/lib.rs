//! Clean-room model of the consensus message types that #115 writes through serde_json::value::Serializer,
//! and of one info request enum. Field names, order and offsets come from the #115 derive bodies and
//! .rodata; type names and the ConsensusError variant subset are ours. Only built, never run.
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

macro_rules! hash { ($n:ident, $l:expr) => {
    pub struct $n(pub [u8; $l]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut slice = [0u8; 2 + 2 * $l];
            impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
        }
    }
} }
hash!(H160, 20);
hash!(H256, 32);

/// A derived newtype: RawValueEmitter rejects it, so serialize_field has no string path for it.
#[derive(Serialize)]
pub struct Address(pub H160);
#[derive(Serialize)]
pub struct Round(pub u64);
#[derive(Serialize)]
pub struct Hardfork { version: u64, round: Round }
#[derive(Serialize)]
pub struct CommittedRound(u64);
#[derive(Serialize)]
pub struct BlockHash(pub H256);

/// Map stored as a short ring of pairs or as a tree; the two forms share the capacity niche.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(i) => i.next().map(|(k, v)| (k, v)), Self::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { Self::Small(m) => Iter::Small(m.iter()), Self::Large(m) => Iter::Large(m.iter()) }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}

#[derive(Serialize)]
pub struct Qc { hardfork: Hardfork, round: Round, certified_parent_round: Round, committed_round: CommittedRound, block_hash: BlockHash, signers: Vec<Address> }
#[derive(Serialize)]
pub struct Tc { round: Round, high_qc_round: Round, hardfork: Hardfork, validator_to_attested_round: L1Map<Address, Round> }
#[derive(Serialize)]
pub struct LogBlock { proposer: Address, round: Round, tx_hashes: Box<[H256]>, time: NaiveDateTime, qc: Qc, tc: Option<Tc>, hash: BlockHash }
#[derive(Serialize)]
pub struct Vote { validator: Address, hardfork: Hardfork, round: Round, certified_parent_round: Round, committed_round: CommittedRound, block_hash: BlockHash }
#[derive(Serialize)]
pub struct Timeout { validator: Address, round: Round, hardfork: Hardfork, high_qc_round: Round }
#[derive(Serialize)]
pub struct ClientBlock { round: Round, time: NaiveDateTime, txs: Vec<H256>, proof_len: usize, txs_len: usize }
#[derive(Serialize)]
pub struct HorizonStatus { horizon_margin: i64, n_queries_beyond_horizon: u64 }
#[derive(Serialize)]
pub struct RpcRequest { after_round: Round, until_block_hash: BlockHash }
#[derive(Serialize)]
pub struct ValidatorStakes { validator_to_stake: L1Map<Address, u64>, hard_validators: BTreeSet<Address> }
#[derive(Serialize)]
pub struct EpochStakes { stakes: ValidatorStakes, jailed_validators: Option<BTreeSet<Address>> }
#[derive(Serialize)]
pub struct HeartbeatSnapshot { validator_set_snapshot: EpochStakes, validator_to_last_heard_round: L1Map<Address, Round> }
#[derive(Serialize)]
pub struct Heartbeat { validator: Address, executed_round: Round, random_id: u32, horizon_status: HorizonStatus, snapshot: Option<HeartbeatSnapshot> }
#[derive(Serialize)]
pub struct RoundJail { round: Round, round_to_jailed_validators: Box<[(Round, BTreeSet<Address>)]> }
#[derive(Serialize)]
pub struct VoteState { round: Round, last_vote_round: Round, last_commit_round: Round, qc_round: Round, jailed_validators: Option<BTreeSet<Address>> }
#[derive(Serialize)]
pub struct BlockNumber { n: u64, last_block_hash: Option<BlockHash> }
#[derive(Serialize)]
pub struct States { jail: RoundJail, vote: VoteState, number: BlockNumber }
pub fn j3(a: &States) -> usize { serde_json::to_value(a).map(|v| v.is_object() as usize).unwrap_or(7) }
#[derive(Serialize)]
pub struct HeartbeatAck { validator: Address, heartbeat_validator: Address, random_id: u32, executed_round: Round }

#[derive(Serialize)]
pub enum MsgConcise { Tx(H256), Block(LogBlock), Vote(Box<Vote>), Timeout(Timeout), Tc(Tc), Heartbeat(Box<Heartbeat>), HeartbeatAck(Box<HeartbeatAck>) }
#[derive(Serialize)]
pub enum OutMsgConcise { Block(LogBlock), ClientBlock(ClientBlock), Vote { vote: Box<Vote>, destination: Address }, Timeout(Timeout), Tc(Tc), Heartbeat(Box<Heartbeat>), HeartbeatAck { heartbeat_ack: Box<HeartbeatAck>, destination: Address }, Tx(H256), RpcRequest(RpcRequest) }
#[derive(Serialize)]
pub enum ConsensusError {
    BlockAlreadyRegistered(BlockHash), ClientBlockTx(H256), NodeMsgDeserialize(std::net::Ipv4Addr),
    AddTxDuplicate(H256), AddTxCommitted(H256), AddTxNotSignedAction(H256), MissingValidatorSetRound(Round),
    BlockTooManyTxs(usize), TxTooLarge { n_bytes: u64 }, SignerNotValidator(H160), Other(String),
    QcRoundBeforeHardfork { block_round: Round, last_commit_round: Round },
    UnexpectedHardfork { hardfork: Hardfork, expected: Hardfork },
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SnapshotRequest {
    ReferrerStates,
    L4Snapshots {
        include_users: bool,
        include_trigger_orders: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        coin: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        include_l4_details: bool,
    },
}
fn is_false(b: &bool) -> bool { !*b }
#[derive(Serialize)]
pub struct Outer { id: u64, msg: MsgConcise, out: OutMsgConcise, res: Result<H160, ConsensusError> }
pub fn j1(m: &Outer) -> usize { serde_json::to_value(m).map(|v| v.is_object() as usize).unwrap_or(7) }

#[derive(Serialize)]
pub struct SnapshotArgs { request: SnapshotRequest, file: String }
#[derive(Serialize)]
pub struct SnapshotOptions { request: SnapshotRequest, include_heights: bool }
pub fn j2(a: &SnapshotArgs, b: &SnapshotOptions) -> usize {
    serde_json::to_value(a).map(|v| v.is_object() as usize).unwrap_or(7) + serde_json::to_value(b).map(|v| v.is_object() as usize).unwrap_or(7)
}

/// rustc merges codegen units below a size minimum. These instantiations keep the alloc::vec unit
/// (home of <Vec<Bucket<String, Value>> as Drop>::drop) apart from the serde_json::value::ser unit,
/// as in #115, where those functions are far apart and the Vec drop stays a call.
pub mod pad {
    pub struct Tag<const N: usize>(String, [u8; N]);
    pub fn one<const N: usize>(v: &mut Vec<Tag<N>>, o: Vec<Tag<N>>) {
        v.retain_mut(|t| t.1.len() + t.0.len() > 3);
        v.dedup_by(|a, b| a.0 == b.0);
        v.splice(1..2, o);
    }
    /// A Vec element that owns a JSON object: gives the alloc::vec unit its own path into the Map drop.
    pub struct Objects(serde_json::Map<String, serde_json::Value>);
    pub fn objects(v: *mut Vec<Objects>) { unsafe { std::ptr::drop_in_place(v) } }
    macro_rules! many { ($($n:literal)*) => { pub fn all(p: *mut ()) { unsafe { $( one::<$n>(&mut *(p as *mut _), std::ptr::read(p as *const _)); )* } } } }
    many!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
}
