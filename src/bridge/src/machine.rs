//! Node #115 `l1/src/bridge2.rs` validator quorum, signing, finalization, and
//! pruning state machine.
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Grounded directly in node #115 `.text` disassembly:
//! - `0x422e0f0..0x422e273` (`387 B`): exact 128-bit validator stake quorum check
//!   `2u128 * total_stake < 3u128 * voted_stake` with checked `u64` summation.
//! - `0x44d2370..0x44d279a` (`1,066 B`): exact 15-field `Bridge2` memory offsets.
//! - `0x44d6400..0x44d667c` (`636 B`) and `0x44d6680..0x44d69e7` (`871 B`): deposit vote and
//!   finished deposit, see [`crate::deposit_votes`].
//! - `0x44d69f0..0x44d7210` (`2,080 B`): `sign_validator_set_update`, with the round of an epoch
//!   opened by `0x3688f90`.
//! - `0x44d7210..0x44d7860` (`1,616 B`): `sign_withdrawal` (`0x154`, tag `5`, `0x7e`, `0x94`, `0x1a2`).
//! - `0x44d7b10..0x44d7f07` (`1,015 B`): `vote_withdrawal_finalized` (`0x154`, `0x2b`, `0x94`, `0x1a2`).
//! - `0x44d7860..0x44d7b10` (`688 B`): `prune` over `finished_deposits_data` (`+0x160`, stride `0x68`),
//!   `finished_withdrawal_to_time` (`+0x1a0`), and `last_pruned_deposit_block_number` (`+0x1d0`).
//! - `0x44d7f10..0x44d83e2` (`1,234 B`): `vote_validator_set_finalized`, which selects the epoch in
//!   the validator history (`+0x58`).

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet, VecDeque};

use global_constants::ChainName;

use crate::deposit_votes::{
    DepositElectorate, DepositTracker, DepositVoteKey, DepositVoter, MIN_CREDITED_DEPOSIT_USD,
};
use crate::dvp::DvpRecord;
use crate::dvs::DvsValue;
use crate::finalize_vote::FinalizationAction;
use crate::small_map::SmallMap;
use crate::state_rmp::StateR;
use crate::raw_signature_tracker::OUTSTANDING_VOTE_LIMIT;
use crate::{
    debit_bridge2_balance, BridgeAgentPayload, BridgeRequest, BridgeRequestKey, EthEventId,
    Node115BridgeEvent,
    BRIDGE2_OK_DISCRIMINANT, BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG,
};

/// Exclusive upper bound on bridge withdrawal USD amounts (`u64::MAX / 20`, `0x0ccc_cccc_cccc_cccc`),
/// observed at `0x44d7270` (`sign_withdrawal`) and `0x44d7b10` (`withdrawal_entry`).
pub const BRIDGE2_AMOUNT_EXCLUSIVE_MAX: u64 = 0x0ccc_cccc_cccc_cccc;

/// Error discriminant for validator-set mismatch observed at `0x44d8067` (`mov $0x37, %ax`).
pub const BRIDGE2_ERR_VALIDATOR_SET_MISMATCH: u16 = 0x37;

/// Error discriminant for ECDSA signature recovery failure observed at `0x44d6dc3` and `0x44d73d3`.
pub const BRIDGE2_ERR_RECOVERY_FAILED: u16 = 0x7e;

/// Error discriminant for missing or already-finalized withdrawal observed at `0x44d77c0` and `0x44d7d90`.
pub const BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL: u16 = 0x94;

/// Error discriminant for recovered signer address mismatch observed at `0x44d6e8d`.
pub const BRIDGE2_ERR_SIGNER_MISMATCH: u16 = 0x12e;

/// Error discriminant for out-of-range withdrawal amount observed at `0x44d730e` and `0x44d7b10`.
pub const BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE: u16 = 0x154;

/// Exact 15-field `struct Bridge2` byte offsets recovered from `0x44d2370..0x44d279a`.
/// `dvp` is state +0x60: `0x44d2592` passes `lea 0x60(%r14)` to its writer `0x413b940` right after
/// the key `dvp` (RE-011-i3917-bridge-dvp-rmp); the earlier value 0x1b8 had no such operand.
pub const BRIDGE2_FIELD_OFFSETS: [(&str, usize); 15] = [
    ("r", 0x00),
    ("eth_id_to_deposit_votes", 0x18),
    ("withdrawal_signatures", 0x80),
    ("withdrawal_finalized_votes", 0xb8),
    ("validator_set_signatures", 0xf0),
    ("validator_set_finalized_votes", 0x128),
    ("finished_deposits_data", 0x160),
    ("dvs", 0x180),
    ("finished_withdrawal_to_time", 0x1a0),
    ("dvp", 0x60),
    ("dvpd", 0x1c0),
    ("bal", 0x1c8),
    ("last_pruned_deposit_block_number", 0x1d0),
    ("lfd", 0x1d8),
    ("oaw", 0x1e4),
];

/// Exact 3-word timestamp layout compared by `Bridge2::prune` at `0x44d79a2..0x44d79f8`
/// (`cmp %r15d, 0x48(%rdx); setle` / `cmp %r14d, 0x4c(%rdx); setbe` / `cmp %ebx, 0x50(%rdx); ja`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BridgeTime {
    pub days_or_signed: i32,
    pub secs: u32,
    pub nanos: u32,
}

impl BridgeTime {
    pub const fn new(days_or_signed: i32, secs: u32, nanos: u32) -> Self {
        Self {
            days_or_signed,
            secs,
            nanos,
        }
    }
}

/// #115 stores votes and signatures under this key, so they stay with a validator that gets
/// another signer in the next epoch.
pub type ValidatorKey = [u8; 32];

/// Validator stake entry used by the node #115 quorum predicate (`0x422e0f0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorStake {
    pub key: ValidatorKey,
    pub hot_address: [u8; 20],
    pub cold_address: [u8; 20],
    pub power: u64,
}

/// Complete validator set snapshot for a given bridge epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSetSnapshot {
    pub epoch: u64,
    pub validators: Vec<ValidatorStake>,
}

impl ValidatorSetSnapshot {
    /// The validator that signs with this address. If there are several, the one with the greatest
    /// key votes: `0x36ca5b0` goes on after a match.
    pub fn validator_of_hot(&self, hot: &[u8; 20]) -> Option<&ValidatorStake> {
        self.validators.iter().filter(|v| &v.hot_address == hot).max_by_key(|v| v.key)
    }

    fn key_of_hot(&self, hot: [u8; 20]) -> Result<ValidatorKey, BridgeMachineError> {
        self.validator_of_hot(&hot).map(|v| v.key).ok_or(BridgeMachineError::UnknownValidator(hot))
    }

    pub fn total_stake_checked(&self) -> Option<u64> {
        let mut total = 0u64;
        for v in &self.validators {
            total = total.checked_add(v.power)?;
        }
        Some(total)
    }

    /// `0x36c7b30`: the set that the bridge contract is told. `None` if two validators have the same
    /// stake and addresses, where #115 panics.
    pub fn update(&self) -> Option<ValidatorSetUpdate> {
        let rows = self.validators.iter().map(|v| (v.power, v.hot_address, v.cold_address));
        let members: BTreeSet<_> = rows.collect();
        (members.len() == self.validators.len())
            .then_some(ValidatorSetUpdate { epoch: self.epoch, members })
    }
}

/// A validator set as it goes to the bridge contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSetUpdate {
    pub epoch: u64,
    /// Stake, hot address and cold address, in the order of the signed lists.
    pub members: BTreeSet<(u64, [u8; 20], [u8; 20])>,
}

impl ValidatorSetUpdate {
    ///  iterates  in reverse (descending  order).
    pub fn request(&self) -> BridgeRequest {
        BridgeRequest::UpdateValidatorSet {
            epoch: self.epoch,
            hot_addresses: self.members.iter().rev().map(|m| m.1).collect(),
            cold_addresses: self.members.iter().rev().map(|m| m.2).collect(),
            powers: self.members.iter().rev().map(|m| m.0).collect(),
        }
    }

    /// `0x364cc80`: the stakes are checked before the epoch.
    fn check_range(&self) -> Result<(), BridgeMachineError> {
        let mut words = self.members.iter().map(|m| m.0).chain([self.epoch]);
        let large = words.find(|&word| word >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX);
        large.map_or(Ok(()), |word| Err(BridgeMachineError::AmountOutOfRange(word)))
    }

    fn check_recorded(&self, recorded: Option<&Self>) -> Result<(), BridgeMachineError> {
        match recorded {
            None => Err(BridgeMachineError::MissingEpoch(self.epoch)),
            Some(recorded) if recorded != self => {
                Err(BridgeMachineError::ValidatorSetMismatch { epoch: self.epoch })
            }
            Some(_) => Ok(()),
        }
    }
}

/// Exact node #115 validator stake quorum predicate recovered from `0x422e0f0..0x422e273`.
///
/// Assembly at `0x422e243..0x422e261`:
/// - `2u128 * (total_stake as u128) < 3u128 * (voted_stake as u128)`
/// - Strictly greater than `2/3` (`3 * voted > 2 * total`).
/// - Returns `false` if `total_stake == 0` and `voted_stake == 0`.
#[inline]
pub fn has_bridge_quorum(voted_stake: u64, total_stake: u64) -> bool {
    let two_total = u128::from(total_stake) * 2;
    let three_voted = u128::from(voted_stake) * 3;
    two_total < three_voted
}

/// Evaluate node #115 quorum over a set of voting validators against a validator set,
/// mirroring `0x36c7f70` -> `0x422e0f0` (checked `u64` summation for both `voted_stake`
/// and `total_stake`; any `u64` overflow returns `false`).
pub fn has_bridge_quorum_for_voters(
    voters: &BTreeSet<ValidatorKey>,
    valset: &ValidatorSetSnapshot,
) -> bool {
    let Some(total_stake) = valset.total_stake_checked() else {
        return false;
    };
    let mut voted_stake = 0u64;
    for validator in &valset.validators {
        if voters.contains(&validator.key) {
            let Some(next) = voted_stake.checked_add(validator.power) else {
                return false;
            };
            voted_stake = next;
        }
    }
    has_bridge_quorum(voted_stake, total_stake)
}

fn signed_by_quorum(
    signatures: &BTreeMap<ValidatorKey, [u8; 65]>,
    valset: &ValidatorSetSnapshot,
) -> bool {
    has_bridge_quorum_for_voters(&signatures.keys().copied().collect(), valset)
}

fn recorded_vote(votes: usize) -> BridgeVoteOutcome {
    BridgeVoteOutcome::Pending { votes, ok_discriminant: BRIDGE2_OK_DISCRIMINANT }
}

/// Ordered key representation of `EthEventId` for `BTreeMap` storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthEventKey {
    pub block_number: u64,
    pub t: u64,
    pub event_tag: u8,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}

impl From<&EthEventId> for EthEventKey {
    fn from(id: &EthEventId) -> Self {
        Self {
            block_number: id.block_number,
            t: id.t,
            event_tag: id.event_type.tag(),
            log_index: id.log_index,
            tx_hash: id.tx_hash,
        }
    }
}

/// Deposit payload voted on by validators in `Bridge2::eth_id_to_deposit_votes`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DepositVotePayload {
    pub user: [u8; 20],
    pub usd: u64,
}

/// Value of `Bridge2::finished_deposits_data`, a map keyed by the event
/// (0x68-byte rows at `+0x160`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedDeposit {
    pub payload: DepositVotePayload,
    pub finalized_time: BridgeTime,
}

/// What an accepted deposit vote did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositOutcome {
    /// Nothing was decided. #115 does not tell the caller why.
    Recorded,
    /// The deposit is finished. Below 5 USDC it is not credited.
    Finished { credited: bool },
}

/// The validators that reported each Ethereum transaction as the one that
/// finalized a withdrawal.
pub type WithdrawalFinalizedVotes = BTreeMap<[u8; 32], BTreeSet<ValidatorKey>>;

/// Pending withdrawal tracked between `request_withdrawal`, `sign_withdrawal`, and
/// `vote_withdrawal_finalized`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub user: [u8; 20],
    pub destination: [u8; 20],
    pub usd: u64,
    pub nonce: u64,
    pub agent_payload: BridgeAgentPayload,
    /// Set by the signature that completes a quorum (`0x368b49d`).
    pub signed: bool,
}

/// Outcome of a validator vote or signature submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeVoteOutcome {
    /// Vote/signature recorded without triggering a decision.
    Pending {
        votes: usize,
        ok_discriminant: u16,
    },
    /// Quorum (`3 * voted > 2 * total`) reached and state transition applied.
    QuorumReached {
        votes: usize,
        ok_discriminant: u16,
    },
    /// Operation was a valid idempotent no-op (e.g. `target_epoch <= current_epoch` at `0x44d807c`).
    NoOp {
        ok_discriminant: u16,
    },
}

/// Errors produced by node #115 `Bridge2` state transitions with their observed discriminants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeMachineError {
    /// `0x154`: an amount, stake or epoch `>= 0x0ccc_cccc_cccc_cccc`.
    AmountOutOfRange(u64),
    /// `"bridge2 withdrawal balance bug"` (`0x44d8511`): `bal.checked_sub(amount)` underflowed.
    BalanceUnderflow { balance: u64, amount: u64 },
    /// `0x9e`: an open withdrawal has this user and nonce (`0x3689173`). #115 unwraps it and panics.
    DuplicateWithdrawal(BridgeRequestKey),
    /// `0x2f`: deposit block at or below `last_pruned_deposit_block_number` (`0x44d6484`).
    PrunedDepositBlock {
        block_number: u64,
        last_pruned: u64,
    },
    /// `0x2e`: the deposit is finished and nobody reported this user and amount (`0x44d6670`).
    DepositFinishedOtherwise(EthEventKey),
    /// `0x39`: the voted event is not a deposit (`0x44d6455`).
    NotDepositEvent(Node115BridgeEvent),
    /// `0x2c`: the sender is not in the address set at Exchange `+0xdb8` (`0x285ee31`).
    NotDepositMember([u8; 20]),
    /// `0x7e`: ECDSA signature recovery failed (`0x44d6dc3`, `0x44d73d3`).
    RecoveryFailed,
    /// `0x12e`: recovered signer does not match expected validator hot address (`0x44d6e8d`).
    SignerMismatch {
        expected: [u8; 20],
        recovered: [u8; 20],
    },
    /// `0x94`: withdrawal missing or already finalized (`0x44d77c0`).
    MissingOrFinalizedWithdrawal(BridgeRequestKey),
    /// `0x37`: validator set payload does not match expected epoch validator set (`0x44d8067`).
    ValidatorSetMismatch { epoch: u64 },
    /// `0x9b`: the history has no validators for this epoch (`0x36c7b30`).
    MissingEpoch(u64),
    /// `0x9e`: the signature round of this epoch is open already (`0x3688f90`).
    DuplicateSignatureRound(u64),
    /// `0x2b`: the sender is not a validator of the active epoch (`0x36ca925`).
    UnknownValidator([u8; 20]),
}

impl BridgeMachineError {
    /// Return the exact node #115 `u16` error discriminant when statically observed.
    pub const fn discriminant(&self) -> Option<u16> {
        match self {
            Self::AmountOutOfRange(_) => Some(BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE),
            Self::RecoveryFailed => Some(BRIDGE2_ERR_RECOVERY_FAILED),
            Self::SignerMismatch { .. } => Some(BRIDGE2_ERR_SIGNER_MISMATCH),
            Self::MissingOrFinalizedWithdrawal(_) => {
                Some(BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL)
            }
            Self::ValidatorSetMismatch { .. } => Some(BRIDGE2_ERR_VALIDATOR_SET_MISMATCH),
            Self::PrunedDepositBlock { .. } => Some(0x2f),
            Self::DepositFinishedOtherwise(_) => Some(0x2e),
            Self::NotDepositEvent(_) => Some(0x39),
            Self::NotDepositMember(_) => Some(0x2c),
            Self::UnknownValidator(_) => Some(0x2b),
            Self::DuplicateWithdrawal(_) | Self::DuplicateSignatureRound(_) => Some(0x9e),
            Self::MissingEpoch(_) => Some(0x9b),
            Self::BalanceUnderflow { .. } => None,
        }
    }

    pub const fn panic_message(&self) -> Option<&'static str> {
        match self {
            Self::BalanceUnderflow { .. } => Some(BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG),
            _ => None,
        }
    }
}

/// Signatures for the validator set of one epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureRound {
    pub decided: bool,
    pub signatures: BTreeMap<ValidatorKey, [u8; 65]>,
}

/// Votes that Ethereum finalized the validator set of one epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpochVotes {
    pub decided: bool,
    pub voters: BTreeSet<ValidatorKey>,
}

/// `dvpd` of a state without the member: the reader `0x30f5f90` then puts 10 seconds (`0x4593e8`).
pub const DEFAULT_DVPD: f64 = 10.0;

/// Reconstructed node #115 `Bridge2` state machine covering deposit voting/finalization,
/// withdrawal debit/signing/finalization, validator-set signing/finalization, and pruning.
#[derive(Debug, Clone, PartialEq)]
pub struct Bridge2State {
    pub chain: ChainName,
    pub bridge_contract: [u8; 20],
    pub bal: u64,
    pub last_pruned_deposit_block_number: u64,
    /// A bool: `0x44fb6f0` writes `0xc2 | byte` (RE-011-i3917-bridge-state-rmp).
    pub oaw: bool,
    pub eth_id_to_deposit_votes: DepositTracker,
    pub finished_deposits_data: BTreeMap<EthEventKey, FinishedDeposit>,
    pub pending_withdrawals: BTreeMap<BridgeRequestKey, PendingWithdrawal>,
    pub withdrawal_signatures: BTreeMap<BridgeRequestKey, BTreeMap<ValidatorKey, [u8; 65]>>,
    /// Voters per Ethereum transaction hash.
    pub withdrawal_finalized_votes: BTreeMap<BridgeRequestKey, WithdrawalFinalizedVotes>,
    pub finished_withdrawal_to_time: BTreeMap<BridgeRequestKey, BridgeTime>,
    pub validator_set_signatures: BTreeMap<u64, SignatureRound>,
    pub validator_set_finalized_votes: BTreeMap<u64, EpochVotes>,
    /// `dvp` (+0x60), written by `0x413b940`: the finished deposits whose votes wait for
    /// [`Bridge2State::settle_deposits`], oldest first.
    pub dvp: VecDeque<DvpRecord>,
    /// `dvpd` (+0x1c0), written by `0x4199450`: how many seconds a record stays in `dvp`. Starts
    /// at [`DEFAULT_DVPD`].
    pub dvpd: f64,
    /// `dvs` (+0x180), written by `0x3c6f090`.
    pub dvs: SmallMap<[u8; 20], DvsValue>,
    /// `lfd` (+0x1d8), `Option<NaiveDateTime>`, written by `0x44f9a70`.
    pub lfd: Option<BridgeTime>,
    /// `r` (+0), written by `0x44f9bd0`.
    pub r: StateR,
    /// The `name` String at +0 of the trackers at +0x18, +0x80, +0xb8, +0xf0 and +0x128. Their
    /// values in a live #115 state are not known.
    pub tracker_names: [String; 5],
}

impl Bridge2State {
    pub fn new(chain: ChainName, bridge_contract: [u8; 20]) -> Self {
        Self {
            chain,
            bridge_contract,
            bal: 0,
            last_pruned_deposit_block_number: 0,
            oaw: false,
            eth_id_to_deposit_votes: DepositTracker::default(),
            finished_deposits_data: BTreeMap::new(),
            pending_withdrawals: BTreeMap::new(),
            withdrawal_signatures: BTreeMap::new(),
            withdrawal_finalized_votes: BTreeMap::new(),
            finished_withdrawal_to_time: BTreeMap::new(),
            validator_set_signatures: BTreeMap::new(),
            validator_set_finalized_votes: BTreeMap::new(),
            dvp: VecDeque::new(),
            dvpd: DEFAULT_DVPD,
            dvs: SmallMap::Flat(VecDeque::new()),
            lfd: None,
            r: StateR::B,
            tracker_names: Default::default(),
        }
    }

    /// `0x44d6400`, then `0x44d6680` when the vote decides the deposit.
    ///
    /// A vote on a finished deposit is still recorded if somebody reported the
    /// same user and amount before. Otherwise it is refused with `0x2e`.
    pub fn vote_eth_deposit(
        &mut self,
        voter: DepositVoter,
        eth_id: &EthEventId,
        payload: &DepositVotePayload,
        now: BridgeTime,
        electorate: DepositElectorate,
    ) -> Result<DepositOutcome, BridgeMachineError> {
        let voter = match voter {
            DepositVoter::Validator(hot) => DepositVoteKey::Validator(electorate.validators.key_of_hot(hot)?),
            DepositVoter::Member(address) if !electorate.members.contains(&address) => {
                return Err(BridgeMachineError::NotDepositMember(address));
            }
            DepositVoter::Member(address) => DepositVoteKey::Member(address),
        };
        if payload.usd >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX {
            return Err(BridgeMachineError::AmountOutOfRange(payload.usd));
        }
        if eth_id.event_type != Node115BridgeEvent::Deposit {
            return Err(BridgeMachineError::NotDepositEvent(eth_id.event_type));
        }
        if eth_id.block_number <= self.last_pruned_deposit_block_number {
            return Err(BridgeMachineError::PrunedDepositBlock {
                block_number: eth_id.block_number,
                last_pruned: self.last_pruned_deposit_block_number,
            });
        }
        let event = EthEventKey::from(eth_id);
        let finished = self.finished_deposits_data.contains_key(&event);
        if finished && !self.eth_id_to_deposit_votes.has_report(&event, payload) {
            return Err(BridgeMachineError::DepositFinishedOtherwise(event));
        }
        let decided = self.eth_id_to_deposit_votes.vote(event, payload, voter, electorate);
        if finished || !decided {
            return Ok(DepositOutcome::Recorded);
        }
        let credited = self.finish_deposit(event, payload, now);
        Ok(DepositOutcome::Finished { credited })
    }

    /// `0x44d6680`: store the finished deposit, append it to `dvp` and, from 5 USDC, add it to
    /// `bal`. A deposit that is finished already changes nothing (`0x44d670b`), and one at or below
    /// the last pruned block is not credited (`0x44d691b`). A vote on such a block is refused, but
    /// the recheck of open deposits can still finish one.
    fn finish_deposit(&mut self, event: EthEventKey, payload: &DepositVotePayload, now: BridgeTime) -> bool {
        let Entry::Vacant(slot) = self.finished_deposits_data.entry(event) else {
            return false;
        };
        slot.insert(FinishedDeposit { payload: payload.clone(), finalized_time: now });
        let EthEventKey { block_number, t, log_index, tx_hash, .. } = event;
        // Only deposits get votes (0x44d6453).
        let event_type = Node115BridgeEvent::Deposit;
        self.dvp.push_back((now, EthEventId { block_number, t, event_type, log_index, tx_hash }));
        let credited = block_number > self.last_pruned_deposit_block_number
            && payload.usd >= MIN_CREDITED_DEPOSIT_USD;
        if credited {
            // #115 reports an overflow and then saturates (0x44d69c8..0x44d69e5).
            self.bal = self.bal.saturating_add(payload.usd);
        }
        credited
    }

    /// Selector 0 of the threshold setter `0x54cf1b0` with its dispatcher
    /// `0x54cae80`: store the member fraction at `Bridge2 +0x50`, decide the
    /// open deposits again ([`DepositTracker::decide_open`], `0x36879a0`) and
    /// finish each one with `0x44d6680` at the block time `now` (Exchange
    /// `+0x60`). Returns the decided deposits in order, with whether each was
    /// credited. The setter also stores a second `f64` at `+0x58`, which is not
    /// modelled. Crediting the user (`0x54ee070`, a copy of `0x2c00e90`) is
    /// outside `Bridge2`.
    ///
    /// Evidence: `research/work-items/RE-009-i3923-deposit-recheck-credit-115/`.
    pub fn set_deposit_member_fraction(
        &mut self,
        fraction: f64,
        now: BridgeTime,
        electorate: DepositElectorate,
    ) -> Vec<(EthEventKey, DepositVotePayload, bool)> {
        self.eth_id_to_deposit_votes.member_fraction = fraction;
        let decided = self.eth_id_to_deposit_votes.decide_open(electorate);
        decided
            .into_iter()
            .map(|(event, payload)| {
                let credited = self.finish_deposit(event, &payload, now);
                (event, payload, credited)
            })
            .collect()
    }

    /// `0x44d83f0`: open a withdrawal and take it off the balance. Both errors are panics in
    /// #115. The only caller, `withdraw3` (`0x2c3edb0`), rules them out with its checks of the
    /// balance, the amount and the nonce, so none of those is repeated here. In particular the
    /// key of a finished withdrawal is free again.
    pub fn request_withdrawal(
        &mut self,
        user: [u8; 20],
        destination: [u8; 20],
        usd: u64,
        nonce: u64,
    ) -> Result<BridgeAgentPayload, BridgeMachineError> {
        let key = BridgeRequestKey {
            address: user,
            word: nonce,
        };
        if self.pending_withdrawals.contains_key(&key) {
            return Err(BridgeMachineError::DuplicateWithdrawal(key));
        }
        let before = self.bal;
        if debit_bridge2_balance(&mut self.bal, usd).is_err() {
            return Err(BridgeMachineError::BalanceUnderflow {
                balance: before,
                amount: usd,
            });
        }
        let req = BridgeRequest::RequestWithdrawal {
            user,
            destination,
            usd,
            nonce,
        };
        let agent_payload = req.to_agent_payload(self.chain, &self.bridge_contract);
        self.pending_withdrawals.insert(
            key.clone(),
            PendingWithdrawal {
                user,
                destination,
                usd,
                nonce,
                agent_payload: agent_payload.clone(),
                signed: false,
            },
        );
        self.withdrawal_signatures.entry(key).or_default();
        Ok(agent_payload)
    }

    /// Validator withdrawal signature submission modeling `0x44d7210..0x44d7860`:
    /// 1. Rejects `usd >= 0x0ccc_cccc_cccc_cccc` with `0x154`.
    /// 2. Computes `BridgeRequest::RequestWithdrawal` (tag `5`) EIP-712 `BridgeAgentPayload`.
    /// 3. Invokes caller-provided ECDSA signer recovery (`recover(&payload, &sig)`);
    ///    `None` -> `0x7e`, recovered address != `validator_hot` -> `0x12e`.
    /// 4. Verifies matching pending withdrawal exists and is not finalized -> else `0x94`.
    /// 5. Records the signature. The withdrawal becomes `signed` if this vote completes a
    ///    quorum (`0x368acd0`). Votes that had one before, because stakes moved, do not.
    ///
    /// #115 gives the caller the same success for all of these outcomes.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_withdrawal(
        &mut self,
        validator_hot: [u8; 20],
        user: [u8; 20],
        destination: [u8; 20],
        usd: u64,
        nonce: u64,
        signature: [u8; 65],
        valset: &ValidatorSetSnapshot,
        recover: impl FnOnce(&BridgeAgentPayload, &[u8; 65]) -> Option<[u8; 20]>,
    ) -> Result<BridgeVoteOutcome, BridgeMachineError> {
        if usd >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX {
            return Err(BridgeMachineError::AmountOutOfRange(usd));
        }
        let req = BridgeRequest::RequestWithdrawal {
            user,
            destination,
            usd,
            nonce,
        };
        let payload = req.to_agent_payload(self.chain, &self.bridge_contract);
        let recovered = recover(&payload, &signature).ok_or(BridgeMachineError::RecoveryFailed)?;
        if recovered != validator_hot {
            return Err(BridgeMachineError::SignerMismatch {
                expected: validator_hot,
                recovered,
            });
        }
        // Only the equal-address branch at 0x44d7480 consults the
        // active snapshot, before either pending-key lookup.
        let validator = valset.key_of_hot(validator_hot)?;
        let key = BridgeRequestKey {
            address: user,
            word: nonce,
        };
        let Some(pending) = self.pending_withdrawals.get_mut(&key) else {
            return Err(BridgeMachineError::MissingOrFinalizedWithdrawal(key));
        };
        if pending.destination != destination || pending.usd != usd {
            return Err(BridgeMachineError::MissingOrFinalizedWithdrawal(key));
        }

        let sigs = self.withdrawal_signatures.entry(key).or_default();
        let before = pending.signed || signed_by_quorum(sigs, valset);
        sigs.insert(validator, signature);
        let votes = sigs.len();
        if !before && signed_by_quorum(sigs, valset) {
            pending.signed = true;
            return Ok(BridgeVoteOutcome::QuorumReached {
                votes,
                ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
            });
        }
        Ok(BridgeVoteOutcome::Pending {
            votes,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    }

    /// `0x44d7b10`: a validator reports the Ethereum transaction that finalized a withdrawal.
    /// The vote that completes a quorum for one transaction finishes the withdrawal. Votes that
    /// had one before, because stakes moved, do not (`0x368cdf3..0x368ce47`).
    pub fn vote_withdrawal_finalized(
        &mut self,
        validator_hot: [u8; 20],
        action: &FinalizationAction,
        now: BridgeTime,
        valset: &ValidatorSetSnapshot,
    ) -> Result<BridgeVoteOutcome, BridgeMachineError> {
        let &FinalizationAction { hash, nonce, amount, user, destination } = action;
        if amount >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX {
            return Err(BridgeMachineError::AmountOutOfRange(amount));
        }
        let validator = valset.key_of_hot(validator_hot)?;
        let key = BridgeRequestKey { address: user, word: nonce };
        let pending = self.pending_withdrawals.get(&key);
        if !pending.is_some_and(|p| p.destination == destination && p.usd == amount) {
            return Err(BridgeMachineError::MissingOrFinalizedWithdrawal(key));
        }
        let pending = |votes| BridgeVoteOutcome::Pending {
            votes,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        };
        let known = self.withdrawal_finalized_votes.get(&key).and_then(|votes| votes.get(&hash));
        // 0x368cc5c: such a vote is dropped, and the caller is not told.
        if known.is_none() && self.open_finalized_votes(&validator) > OUTSTANDING_VOTE_LIMIT {
            return Ok(pending(0));
        }
        let voters = self
            .withdrawal_finalized_votes
            .entry(key.clone())
            .or_default()
            .entry(hash)
            .or_default();
        let before = has_bridge_quorum_for_voters(voters, valset);
        voters.insert(validator);
        let votes = voters.len();
        if before || !has_bridge_quorum_for_voters(voters, valset) {
            return Ok(pending(votes));
        }
        self.pending_withdrawals.remove(&key);
        self.withdrawal_signatures.remove(&key);
        self.withdrawal_finalized_votes.remove(&key);
        self.finished_withdrawal_to_time.insert(key, now);
        Ok(BridgeVoteOutcome::QuorumReached {
            votes,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    }

    /// `0x4351f60`: the reports of `voter` on withdrawals that are still open.
    fn open_finalized_votes(&self, voter: &ValidatorKey) -> u64 {
        let reports = self.withdrawal_finalized_votes.values().flat_map(BTreeMap::values);
        reports.filter(|voters| voters.contains(voter)).count() as u64
    }

    /// `0x3688f90`: expect signatures for the validator set of an epoch.
    pub fn open_signature_round(&mut self, epoch: u64) -> Result<(), BridgeMachineError> {
        match self.validator_set_signatures.entry(epoch) {
            Entry::Occupied(_) => Err(BridgeMachineError::DuplicateSignatureRound(epoch)),
            Entry::Vacant(slot) => {
                slot.insert(SignatureRound::default());
                Ok(())
            }
        }
    }

    /// `0x44d69f0`: a validator signs the set of an epoch for the bridge contract. `valset` is the
    /// set of the selected epoch, and `recorded` that of the proposed one. No round has to be open.
    pub fn sign_validator_set_update(
        &mut self,
        validator_hot: [u8; 20],
        proposed: &ValidatorSetUpdate,
        signature: [u8; 65],
        valset: &ValidatorSetSnapshot,
        recorded: Option<&ValidatorSetUpdate>,
        recover: impl FnOnce(&BridgeAgentPayload, &[u8; 65]) -> Option<[u8; 20]>,
    ) -> Result<BridgeVoteOutcome, BridgeMachineError> {
        let validator = valset.key_of_hot(validator_hot)?;
        proposed.check_range()?;
        let payload = proposed.request().to_agent_payload(self.chain, &self.bridge_contract);
        let recovered = recover(&payload, &signature).ok_or(BridgeMachineError::RecoveryFailed)?;
        if recovered != validator_hot {
            return Err(BridgeMachineError::SignerMismatch {
                expected: validator_hot,
                recovered,
            });
        }
        proposed.check_recorded(recorded)?;
        let rounds = &mut self.validator_set_signatures;
        if !rounds.contains_key(&proposed.epoch) {
            // 0x4353290: a round that has its quorum no longer counts.
            let open = rounds.values().filter(|r| !r.decided && r.signatures.contains_key(&validator));
            if open.count() as u64 > OUTSTANDING_VOTE_LIMIT {
                return Ok(recorded_vote(0));
            }
        }
        let round = rounds.entry(proposed.epoch).or_default();
        let before = round.decided || signed_by_quorum(&round.signatures, valset);
        round.signatures.insert(validator, signature);
        let votes = round.signatures.len();
        if before || !signed_by_quorum(&round.signatures, valset) {
            return Ok(recorded_vote(votes));
        }
        round.decided = true;
        Ok(BridgeVoteOutcome::QuorumReached { votes, ok_discriminant: BRIDGE2_OK_DISCRIMINANT })
    }

    /// `0x44d7f10`: a validator reports that Ethereum finalized the set of an epoch. The vote that
    /// completes a quorum selects that epoch. #115 does this at `+0x58` of the validator history
    /// (`0x44d80da`), which is not part of the bridge, so the caller has to do it for
    /// [`BridgeVoteOutcome::QuorumReached`]. `valset` is the set of the selected epoch, and
    /// `recorded` that of the proposed one.
    pub fn vote_validator_set_finalized(
        &mut self,
        validator_hot: [u8; 20],
        proposed: &ValidatorSetUpdate,
        valset: &ValidatorSetSnapshot,
        recorded: Option<&ValidatorSetUpdate>,
    ) -> Result<BridgeVoteOutcome, BridgeMachineError> {
        let validator = valset.key_of_hot(validator_hot)?;
        proposed.check_range()?;
        proposed.check_recorded(recorded)?;
        let epoch = proposed.epoch;
        if epoch <= valset.epoch {
            return Ok(BridgeVoteOutcome::NoOp { ok_discriminant: BRIDGE2_OK_DISCRIMINANT });
        }
        let entries = &mut self.validator_set_finalized_votes;
        if !entries.contains_key(&epoch) {
            // 0x4352850, as above.
            let open = entries.values().filter(|e| !e.decided && e.voters.contains(&validator));
            if open.count() as u64 > OUTSTANDING_VOTE_LIMIT {
                return Ok(recorded_vote(0));
            }
        }
        let entry = entries.entry(epoch).or_default();
        let before = entry.decided || has_bridge_quorum_for_voters(&entry.voters, valset);
        entry.voters.insert(validator);
        let votes = entry.voters.len();
        if before || !has_bridge_quorum_for_voters(&entry.voters, valset) {
            return Ok(recorded_vote(votes));
        }
        entry.decided = true;
        // 0x368a570: older rounds go, and the one of this epoch stays.
        self.validator_set_signatures.retain(|&round, _| round >= epoch);
        Ok(BridgeVoteOutcome::QuorumReached { votes, ok_discriminant: BRIDGE2_OK_DISCRIMINANT })
    }

    /// Exact deposit and withdrawal pruning modeling `0x44d7860..0x44d7b10`:
    /// 1. Starts with `max_block = self.last_pruned_deposit_block_number` (`+0x1d0`).
    /// 2. Scans `finished_deposits_data` (`+0x160`, stride `0x68`): for every entry with
    ///    `entry.finalized_time <= cutoff`, sets `max_block = max_block.max(entry.eth_block_number)`.
    /// 3. Prunes `finished_deposits_data` entries whose `eth_block_number <= max_block`
    ///    (call `0x3cea1d0`), and `finished_withdrawal_to_time` entries whose `time <= cutoff`
    ///    (call `0x3cea540`).
    /// 4. Stores `self.last_pruned_deposit_block_number = max_block` (`0x44d7af9`).
    pub fn prune(&mut self, cutoff: BridgeTime) -> (usize, usize) {
        let mut max_block = self.last_pruned_deposit_block_number;
        for (event, deposit) in &self.finished_deposits_data {
            if deposit.finalized_time <= cutoff {
                max_block = max_block.max(event.block_number);
            }
        }
        let deposits_before = self.finished_deposits_data.len();
        self.finished_deposits_data
            .retain(|event, _| event.block_number > max_block);
        let pruned_deposits = deposits_before - self.finished_deposits_data.len();

        let withdrawals_before = self.finished_withdrawal_to_time.len();
        self.finished_withdrawal_to_time
            .retain(|_, time| *time > cutoff);
        let pruned_withdrawals = withdrawals_before - self.finished_withdrawal_to_time.len();

        self.last_pruned_deposit_block_number = max_block;
        (pruned_deposits, pruned_withdrawals)
    }
}
