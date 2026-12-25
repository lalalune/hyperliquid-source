//! Records of the bridge state (component `bridge`).
use super::*;

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum BridgeEvent { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
/// One bridge event on the settlement chain.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct EthEventId { #[serde(rename = "b", alias = "block_number")] pub b: u64, #[serde(rename = "t", alias = "tx_index")] pub t: u64, #[serde(rename = "e", alias = "event_type")] pub e: BridgeEvent, #[serde(rename = "i", alias = "event_index")] pub i: u64, #[serde(rename = "h", alias = "tx_hash")] pub h: Hash32 }
#[derive(De)] pub struct FinishedDeposit { #[serde(rename = "u", alias = "user")] pub u: User, #[serde(rename = "s", alias = "usd")] pub s: u64, #[serde(rename = "t", alias = "time")] pub t: Time }
/// Deposit votes a validator sent, with the last time it did.
#[derive(De)] pub struct DepositStats { #[serde(default)] pub ms: Option<Time>, #[serde(default)] pub nv: u64, #[serde(default)] pub ne: u64 }
/// Reserve left by a deposit in progress; nothing is stored when there is none.
#[derive(De)] pub enum BridgeReserve { U, D { i: UsdcNtl, a: UsdcNtl } }
impl Default for BridgeReserve { fn default() -> Self { Self::U } }
/// The signature tracker is a second named newtype over the same inner record as `VoteTracker`.
#[derive(De)] #[serde(bound(deserialize = "P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
#[serde(rename = "SignatureTracker")] pub struct SigTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(pub VoteTrackerInner<P, K, V, A, B, S>);
#[derive(De)] pub struct Bridge2 {
    pub eth_id_to_deposit_votes: VoteTracker<HardQuorum, EthEventId, UserUsd, Validator, CValidator, ()>, pub finished_deposits_data: L1Map<EthEventId, FinishedDeposit>,
    #[serde(default)] pub dvp: std::collections::VecDeque<(Time, EthEventId)>, #[serde(default = "missing::ten_seconds")] pub dvpd: Duration, #[serde(default)] pub dvs: L1Map<CValidator, DepositStats>, #[serde(default)] pub lfd: Option<Time>,
    pub withdrawal_signatures: SigTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, Signature>, pub withdrawal_finalized_votes: VoteTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()>,
    pub finished_withdrawal_to_time: L1Map<UserNonce, Time>, pub validator_set_signatures: SigTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature>, pub validator_set_finalized_votes: VoteTracker<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()>,
    pub bal: UsdcNtl, #[serde(default)] pub last_pruned_deposit_block_number: u64, #[serde(default)] pub oaw: bool, pub r: BridgeReserve,
}
pub fn run(b: &[u8]) {
    use_it::<Bridge2>(b);
    use_it::<EthEventId>(b);
    use_it::<Option<EthEventId>>(b);
    use_it::<L1Map<EthEventId, FinishedDeposit>>(b);
    use_it::<BridgeReserve>(b);
    use_it::<Vec<BridgeReserve>>(b);
    walk::<EthEventId, FinishedDeposit>(std::hint::black_box(Default::default()));
    walk::<UserNonce, Time>(std::hint::black_box(Default::default()));
    walk::<EthEventId, UniqueKeyState<UserUsd, Validator, CValidator, ()>>(std::hint::black_box(Default::default()));
    walk::<UserUsd, ValueState<Validator, CValidator, ()>>(std::hint::black_box(Default::default()));
    walk::<Validator, ()>(std::hint::black_box(Default::default()));
    walk::<CValidator, ()>(std::hint::black_box(Default::default()));
    walk::<UserNonce, UniqueKeyState<Hash32, Validator, NoVoter, Signature>>(std::hint::black_box(Default::default()));
    walk::<Hash32, ValueState<Validator, NoVoter, Signature>>(std::hint::black_box(Default::default()));
    walk::<Validator, Signature>(std::hint::black_box(Default::default()));
    walk::<NoVoter, Signature>(std::hint::black_box(Default::default()));
    walk::<UserNonce, UniqueKeyState<Hash32, Validator, NoVoter, ()>>(std::hint::black_box(Default::default()));
    walk::<Hash32, ValueState<Validator, NoVoter, ()>>(std::hint::black_box(Default::default()));
    walk::<NoVoter, ()>(std::hint::black_box(Default::default()));
    walk::<u64, UniqueKeyState<(), Validator, NoVoter, Signature>>(std::hint::black_box(Default::default()));
    walk::<(), ValueState<Validator, NoVoter, Signature>>(std::hint::black_box(Default::default()));
    walk::<u64, UniqueKeyState<(), Validator, NoVoter, ()>>(std::hint::black_box(Default::default()));
    walk::<(), ValueState<Validator, NoVoter, ()>>(std::hint::black_box(Default::default()));
}
