//! Records of the bridge state (component `bridge`).
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum BridgeEvent { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
/// One bridge event on the settlement chain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct EthEventId { pub b: u64, pub t: u64, pub e: BridgeEvent, pub i: u64, pub h: Hash32 }
#[derive(Clone)] pub struct FinishedDeposit { pub u: User, pub s: u64, pub t: Time }
/// Deposit votes a validator sent, with the last time it did.
#[derive(Clone)] pub struct DepositStats { pub ms: Option<Time>, pub nv: u64, pub ne: u64 }
/// Reserve left by a deposit in progress; nothing is stored when there is none.
#[derive(Clone)] pub enum BridgeReserve { U, D { i: UsdcNtl, a: UsdcNtl } }
/// The signature tracker is a second named newtype over the same inner record as `VoteTracker`.
#[derive(Clone)]
pub struct SigTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(pub VoteTrackerInner<P, K, V, A, B, S>);
#[derive(Clone)] pub struct Bridge2 {
    pub eth_id_to_deposit_votes: VoteTracker<HardQuorum, EthEventId, UserUsd, Validator, CValidator, ()>, pub finished_deposits_data: L1Map<EthEventId, FinishedDeposit>,
    pub dvp: std::collections::VecDeque<(Time, EthEventId)>, pub dvpd: Duration, pub dvs: L1Map<CValidator, DepositStats>, pub lfd: Option<Time>,
    pub withdrawal_signatures: SigTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, Signature>, pub withdrawal_finalized_votes: VoteTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()>,
    pub finished_withdrawal_to_time: L1Map<UserNonce, Time>, pub validator_set_signatures: SigTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature>, pub validator_set_finalized_votes: VoteTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()>,
    pub bal: UsdcNtl, pub last_pruned_deposit_block_number: u64, pub oaw: bool, pub r: BridgeReserve,
}
