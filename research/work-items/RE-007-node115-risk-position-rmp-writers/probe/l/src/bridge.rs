//! Records of the bridge state (component `bridge`).
use super::*;

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum BridgeEvent { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
/// One bridge event on the settlement chain.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct EthEventId { #[serde(rename = "b")] pub b: u64, #[serde(rename = "t")] pub t: u64, #[serde(rename = "e")] pub e: BridgeEvent, #[serde(rename = "i")] pub i: u64, #[serde(rename = "h")] pub h: Hash32 }
#[derive(Ser, PartialEq)] pub struct FinishedDeposit { #[serde(rename = "u")] pub u: User, #[serde(rename = "s")] pub s: u64, #[serde(rename = "t")] pub t: Time }
/// Deposit votes a validator sent, with the last time it did.
#[derive(Ser, PartialEq)] pub struct DepositStats { #[serde(skip_serializing_if = "is_default")] pub ms: Option<Time>, #[serde(skip_serializing_if = "is_default")] pub nv: u64, #[serde(skip_serializing_if = "is_default")] pub ne: u64 }
/// Reserve left by a deposit in progress; nothing is stored when there is none.
#[derive(Ser, PartialEq)] pub enum BridgeReserve { U, D { i: UsdcNtl, a: UsdcNtl } }
impl Default for BridgeReserve { fn default() -> Self { Self::U } }
/// The signature tracker is a second named newtype over the same inner record as `VoteTracker`.
#[derive(Ser, PartialEq)] 
#[serde(rename = "SignatureTracker")] pub struct SigTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(pub VoteTrackerInner<P, K, V, A, B, S>);
#[derive(Ser, PartialEq)] pub struct Bridge2 {
    pub eth_id_to_deposit_votes: VoteTracker<HardQuorum, EthEventId, UserUsd, Validator, CValidator, ()>, pub finished_deposits_data: L1Map<EthEventId, FinishedDeposit>,
    #[serde(skip_serializing_if = "is_default")] pub dvp: std::collections::VecDeque<(Time, EthEventId)>,  pub dvpd: Duration, #[serde(skip_serializing_if = "is_default")] pub dvs: L1Map<CValidator, DepositStats>, #[serde(skip_serializing_if = "is_default")] pub lfd: Option<Time>,
    pub withdrawal_signatures: SigTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, Signature>, pub withdrawal_finalized_votes: VoteTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()>,
    pub finished_withdrawal_to_time: L1Map<UserNonce, Time>, pub validator_set_signatures: SigTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature>, pub validator_set_finalized_votes: VoteTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()>,
    pub bal: UsdcNtl, #[serde(skip_serializing_if = "is_default")] pub last_pruned_deposit_block_number: u64, #[serde(skip_serializing_if = "is_default")] pub oaw: bool, pub r: BridgeReserve,
}
pub fn run() {
    all::<Bridge2>();
    all::<EthEventId>();
    all::<L1Map<EthEventId, FinishedDeposit>>();
    all::<BridgeReserve>();
    all::<Vec<BridgeReserve>>();
}
