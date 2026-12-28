//! Signed actions carried by a local block.
//!
//! Recovery, nonce and expiry checks and their order are those of node #115
//! (`0x3713300`, `0x54848e0`). A failure there rejects one action and the next
//! still runs. An action whose effects this engine does not implement refuses
//! the whole block, because skipping it would give a wrong state without an
//! error. `plan` finds most of these. Whether an order trades depends on the
//! actions before it, so `Plan::run` can refuse too, and its caller then
//! restores the ledgers.
//!
//! The payload framing is local. The batch inside it is the #115 record form.

pub mod account_class;
pub mod move_token;
mod bundles;
mod claim_rewards;
pub use claim_rewards::{ClaimEvent, RewardPrices};
pub(crate) use claim_rewards::Claims;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use action_wire::eip712::ChainSelector;
use action_wire::nonce_set::NonceRing;
use action_wire::replay::{
    ActionWeight, BlockClock, ExpiryUsage, ReplayAdmission, ReplayCounters,
};
use action_wire::user::orders::{OrderAction, OrderId};
use action_wire::user::nested::NestedAction;
use action_wire::user::nested::global::XxName;
use action_wire::user::{
    ContainerMode, DecodedMultiSig, L1Action, MultiSigAccount, MultiSigState, NamedAction, SignedAction,
    SignedActionError, UserAction,
};
use action_wire::{ActionContext, Address};
use exchange::action_dispatch::order_batch::Batch;
use exchange::clock::ExchangeTime;
use exchange::global_actions::markets_at_cap;
use exchange::hard_policy::HardPolicy;
use exchange::trading::OrderError;
use action_dispatch::accounts::builder_fee;
use action_dispatch::builder_approval::{self, Status};
use action_dispatch::checks::{FROZEN_TOKEN, Market};
use action_dispatch::display_name_state::{self, Status as NameStatus};
use action_dispatch::{referral_code, set_referrer};
use action_dispatch::selection::DispatchError;
use bridge::{Bridge2State, BridgeStatsContext, BridgeTime, canonical_bridge2_address};
use chrono::{DateTime, Datelike, Timelike};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use dex_registry::registry::Pdi;
use global_constants::ChainName;
use node115_assets::PerpAsset;
use node115_assets::qtys::NoopOverflowSink;
use node115_consensus::{RecoveryContext, verification_primitives};
use node115_daycount_date::node115_date_from_ce_days;
use node115_orderbook::matching::CancelError;
use node115_orderbook::Books;
use node115_orderbook::trigger::TriggerBook;
use node115_staking::{STATUS_UNKNOWN_USER, SignerClass, StakingChain, action_class};
use node115_staking::delegation::DelegationState;
use node115_staking::jailing::{JailingAction, JailingTime};
use node115_staking::validator_lifecycle::ValidatorLifecycleState;
use node115_staking::withdrawal_queue::{
    TAG_INSUFFICIENT_WITHDRAW_BALANCE, TAG_LONG_TERM_STAKING_LOCKED, WithdrawalQueueState,
};

use crate::cum_ledger::{Coverage, Moves};
use crate::agents::Agents;
use crate::delegation;
use crate::epochs::EpochTracker;
use crate::fee_tiers;
use crate::force_epoch;
use crate::engine::chain_to_staking_chain;
use crate::global_votes::{Choice, DisabledNodes, Freeze, Selected};
use crate::l1_validators::{self, L1Validators};
use crate::l1_to_evm::{L1ToEvm, Route};
use crate::global_prices;
use crate::l1_votes::{self, L1Votes};
use crate::ledgers::{AccountSettings, Ledgers, put, take};
use crate::isolated_margin;
use crate::multi_sig_users::{self, MultiSigUsers};
use crate::quote_tokens::QuoteTokenState;
use crate::{perp_deploy, spot_deployment, spot_token_actions, spot_token_deployment};
use action_dispatch::multisig_signers::MultiSigSigners;
use crate::leverage;
use crate::vault_address;
use crate::modify;
use crate::perp_ledger::{self, PerpLedger};
use crate::trades::{Due, Venue, advance, main_dex};
use crate::spot_orders::{self, FIRST_SPOT_ASSET};
use crate::spot_trades::{self, SPOT_ASSETS, SpotTrades};
use crate::spot_send::{self, TokenIds};
use crate::schedule_cancel::{self, Tracker};
use crate::signers;
use crate::state_start::Started;
use crate::state_start::orders::{Place, TAG_NO_SPOT};
use crate::sub_accounts::{self, SubAccounts};
use crate::user_vaults::{self, Vaults};
use crate::usd;
use crate::withdraw3;
use vaults::deposit::{PROTECTED_VAULT_SET_A, PROTECTED_VAULT_SET_B};
use crate::withdrawal_votes;
use crate::validator_set_votes;
use crate::validators;

/// Blocks without this prefix carry opaque bytes, which are only hashed.
const MAGIC: [u8; 8] = *b"HLNACT01";
/// `0x2608ee0` and `0x250f370` refuse more rows than this.
const MAX_CANCELS: usize = 10_000;
const TAG_TOO_LONG: u16 = action_dispatch::limits::LENGTH_ERROR;
/// `0x5533140` refuses a fee text of more bytes than this, and `0x2c08600` a
/// display name.
const MAX_TEXT: usize = 100;
/// `0x55f43a0` wants this balance of a builder, in units of 10^-6 USD.
pub(crate) const MIN_BUILDER_BALANCE: i64 = 100_000_000;
pub(crate) const TAG_BUILDER_BALANCE: u16 = 0x138;
/// `0x2c16460` and `0x2c3d2e0` refuse this amount and more.
pub(crate) const STAKING_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
pub(crate) const TAG_STAKING_LIMIT: u16 = 0x154;
const TAG_NO_NATIVE_TOKEN: u16 = 0x10a;
/// `0x2c1d590`, if `evm_enabled` (Exchange `+0x42ad`) is off.
const TAG_NO_EVM: u16 = 0x92;
const TAG_NOTHING_TO_WITHDRAW: u16 = 0x31;
const TAG_NOTHING_TO_DEPOSIT: u16 = 0x30;
pub(crate) const TAG_SPOT_BALANCE: u16 = 0x2d;
pub(crate) const TAG_OVERFLOW: u16 = 0xc3;
const TAG_DUSTING_ALREADY_OFF: u16 = 0x147;
const TAG_DUSTING_ALREADY_ON: u16 = 0x148;

/// What became of one action, in block order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionResult {
    /// Not executed, with the #115 error tag.
    Rejected(u16),
    Noop,
    /// Done, with nothing to report.
    Applied,
    /// The address of the new sub-account.
    SubAccountCreated(Address),
    /// The address of the new vault.
    VaultCreated(Address),
    /// One entry per requested order. A failed row does not stop the others.
    Cancelled(Vec<Result<u64, CancelError>>),
    /// One order ID or rejection per order, in the order of the action.
    Placed(Vec<Result<u64, OrderError>>),
    /// The warnings of a `setGlobal`.
    PricesSet(Vec<String>),
}

/// Payload of a block at `time_ms` with these actions.
pub fn encode_payload(time_ms: u64, actions: &[SignedAction<'_>]) -> Option<Vec<u8>> {
    let batch = SignedAction::encode_batch(actions, ContainerMode::Map)?;
    Some([&MAGIC[..], &time_ms.to_le_bytes(), &batch].concat())
}

#[derive(Debug)]
enum Step {
    Noop,
    Cancel(Vec<(u32, OrderId)>),
    Order(Batch),
    /// The fee, or the tag of a text that is not one.
    ApproveBuilder { builder: Address, fee: Result<u64, u16> },
    Withdraw { wei: u64 },
    Deposit { wei: u64 },
    ClassTransfer { amount: String, to_perp: bool },
    UsdSend(usd::Send),
    ReserveWeight { weight: u64, destination: Option<Address> },
    Withdraw3 { fee: u64, request: withdraw3::Request },
    SpotSend(spot_send::Send),
    PerpDeploy(perp_deploy::Request),
    SpotDeploy(spot_deployment::Request),
    SpotToken(spot_token_deployment::Request),
    TokenAction(spot_token_actions::Request),
    SubAccountSpotSend(spot_send::SubAccountSend),
    BigBlocks(Option<bool>),
    DisplayName(String),
    ClaimRewards,
    StartFeeTrial([String; 4]),
    LinkStakingUser { user: Address, is_finalize: bool },
    DisableTradingUser(Address),
    RegisterReferrer(String),
    SetReferrer(String),
    DustingOptOut(bool),
    ApproveAgent { agent: Address, name: Option<String> },
    Leverage(leverage::Request),
    IsolatedMargin(isolated_margin::Request),
    /// In milliseconds. `None` removes the time.
    ScheduleCancel(Option<u64>),
    Modify(modify::Request),
    Delegate(delegation::Request),
    Validator(validators::Request),
    Signer(JailingAction),
    DepositVote(l1_validators::Request),
    WithdrawalVote(withdrawal_votes::Request),
    ValidatorSetVote(validator_set_votes::Request),
    ForceEpoch(force_epoch::Request),
    /// A `VoteGlobalAction`.
    VoteGlobal(Choice),
    /// A `validatorL1Vote`.
    L1Vote(l1_votes::Request),
    SetGlobal(global_prices::Request),
    SubAccount(sub_accounts::Request),
    Vault(user_vaults::Request),
    /// The signers, or the tag of a text that does not give them.
    ConvertMultiSig(Result<Option<MultiSigSigners>, u16>),
    /// One of the five actions that call the class setter `0x2c767d0`: the
    /// account named by a user action, its mode and the setter's flag.
    Abstraction { user: Option<Address>, mode: u8, flag: bool },
}

/// Extra state carried for a `multiSig` wrapper (tag `0xba`, arm 52):
/// `0x4d90ee0` prechecks run against pre-block ledgers, `0x3d38680` multiplies
/// the inner weight by `max(sig_count, 1)`, and `0x5536770` -> `0x55f99b0`
/// executes the inner action as `multiSigUser` (or resolved `vaultAddress`).
#[derive(Debug)]
struct PlannedMultiSig {
    outer_wire: Vec<u8>,
    inner_index: usize,
    sig_count: u64,
    inner_unsupported: Option<String>,
}

#[derive(Debug)]
struct Planned {
    context: ActionContext,
    signer: Result<Address, u16>,
    /// Only an account, or a key that acts for one, may sign this.
    known_user: bool,
    /// The account that `vaultAddress` names, and the index of the action.
    named: Option<(Address, usize)>,
    multi_sig: Option<PlannedMultiSig>,
    /// The broadcaster of the bundle of the action (`0x58674cf`).
    broadcaster: Option<Address>,
    step: Step,
}

/// A block payload that this engine can execute in full.
#[derive(Debug)]
pub(crate) struct Plan {
    chain: ChainName,
    time_ms: u64,
    // INFERRED #115 RE-012-peer-ingress. The remainder belongs to the
    // signed clock. Nonce windows and bucket indices still use millis.
    sub_ms_ns: u32,
    /// Those of the block in order. Together they hold all `actions`. Empty for
    /// a block in the format of hl-node, which has no bundles.
    bundles: Vec<bundles::Bundle>,
    actions: Vec<Planned>,
}

/// State behind the replay checks. The nonce ring belongs to the key that signs,
/// and the usage to the account that it acts for (`0x59222b8`).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ReplayLedger {
    pub(crate) time_ms: u64,
    pub(crate) counters: ReplayCounters,
    pub(crate) rings: BTreeMap<Address, NonceRing>,
    pub(crate) usage: BTreeMap<Address, ExpiryUsage>,
    /// Nonzero reserved requests of usage rows (ust.r at +0x28).
    reserved: BTreeMap<Address, u64>,
}

impl ReplayLedger {
    pub(crate) fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// Usage row +0x08 of `user`: the weight that every admitted action has
    /// charged, five times over when expired (RE-012-i11361-action-usage-charge).
    pub(crate) fn charged(&self, user: &Address) -> u64 {
        self.usage.get(user).map_or(0, |usage| usage.weight)
    }

    pub(crate) fn reserved(&self, user: &Address) -> u64 {
        self.reserved.get(user).copied().unwrap_or(0)
    }

    pub(crate) fn set_reserved(&mut self, user: Address, weight: u64) {
        if weight == 0 {
            self.reserved.remove(&user);
        } else {
            self.reserved.insert(user, weight);
        }
    }

    /// An admitted or expired action of `user` was charged.
    pub(crate) fn has_usage(&self, user: &Address) -> bool {
        self.usage.contains_key(user)
    }

    /// Membership in Locus `ust` (`+0x968`), checked by `0x4d90ee0` before `0x12c`
    /// (`RE-010-i11358-locus-ust-writers`, `RE-010-i11358-locus-ust-removal`).
    pub(crate) fn has_ust_row(&self, user: &Address) -> bool {
        self.usage.contains_key(user)
    }

    /// Ensure `user` has a row in Locus `ust`, matching `or_default@0x582c250`.
    pub(crate) fn ensure_ust_row(&mut self, user: Address) {
        self.usage.entry(user).or_default();
    }

    /// Load Locus field 4 `ust` rows decoded from a #115 state file
    /// (`read_locus_ust`, `RE-012-i11358-state-file-locus-ust`).
    pub(crate) fn load_ust(&mut self, ust: &node115_abci::state::state_ust::Ust) {
        for (user, row) in &ust.rows {
            let last_charge = Some(BlockClock {
                date: row.t.date.packed,
                seconds: row.t.seconds_of_day,
                nanos: row.t.nanoseconds,
            });
            self.usage.insert(user.0, ExpiryUsage { weight: row.upper_r, last_charge });
            self.set_reserved(user.0, row.r);
        }
    }
}

/// The statistics of deposits (`0x5aff7c0`) look a voter up in the same map,
/// Exchange `+0x968`, and lower the word at `+0x10` of its 0x60-byte entry.
/// That is row `+0x08`, the charged weight.
impl BridgeStatsContext for ReplayLedger {
    fn validator_counter_mut(&mut self, signer: &Address) -> Option<&mut u64> {
        self.usage.get_mut(signer).map(|usage| &mut usage.weight)
    }
}

fn selector(chain: ChainName) -> ChainSelector {
    match chain {
        ChainName::Local => ChainSelector::Local,
        ChainName::Sandbox => ChainSelector::Sandbox,
        ChainName::Testnet => ChainSelector::Testnet,
        ChainName::Mainnet => ChainSelector::Mainnet,
    }
}

/// `0x5921e20` gives a `multiSig` (tag `0xba`) to `0x4d90ee0` in place of
/// `0x4d907c0`. Resolves `multi_sig_tracker` (`0x123`), Locus `ust` membership
/// (`0x12c`), `0x4d907c0` known-user lookup (`0x5b`), outer authorization (`0x12b`),
/// signature count (`0x158`), inner signers (`0x12d`), and threshold (`0x125`).
fn resolve_multi_sig(
    outer_wire: &[u8],
    body: &NamedAction<'_>,
    context: &ActionContext,
    curve: &RecoveryContext,
    outer: Address,
    ledgers: &Ledgers,
) -> Result<Result<Address, u16>, &'static str> {
    let target = match DecodedMultiSig::decode(outer_wire) {
        Some(named) => named.payload.payload_multi_sig_user,
        None => return Err("malformed"),
    };
    let members = ledgers.multi_sig.get(&target).map(|signers| {
        (signers.members.iter().copied().collect::<Vec<Address>>(), signers.threshold)
    });
    struct LiveMultiSigState<'a> {
        target: Address,
        members: Option<(Vec<Address>, u64)>,
        ledgers: &'a Ledgers,
    }
    impl MultiSigState for LiveMultiSigState<'_> {
        fn account(&self, multi_sig_user: Address) -> Option<MultiSigAccount<'_>> {
            if multi_sig_user != self.target {
                return None;
            }
            self.members.as_ref().map(|(authorized, threshold)| MultiSigAccount {
                authorized: authorized.as_slice(),
                threshold: *threshold,
            })
        }
        fn is_l1_user(&self, signer: Address) -> bool {
            self.ledgers.replay.has_ust_row(&signer)
        }
        fn resolve_known_user(&self, signer: Address) -> Option<Address> {
            account(self.ledgers, signer, true).ok().map(|who| who.account)
        }
    }
    let state = LiveMultiSigState { target, members, ledgers };
    match body.check_multi_sig_payload(context, curve, outer, &state) {
        Ok(multi_sig_user) => Ok(Ok(multi_sig_user)),
        Err(error) => error.tag().map(Err).ok_or("malformed"),
    }
}

#[cfg(test)]
fn multi_sig(
    outer_wire: &[u8],
    body: &NamedAction<'_>,
    context: &ActionContext,
    curve: &RecoveryContext,
    outer: Address,
) -> Result<u16, &'static str> {
    let empty = Ledgers::new(ChainName::Testnet);
    match resolve_multi_sig(outer_wire, body, context, curve, outer, &empty)? {
        Err(tag) => Ok(tag),
        Ok(_) => Err("unexpected ok on empty ledgers"),
    }
}

/// The account of the key is a multi-sig user, and the key is not an agent
/// (`0x59221c2`).
const TAG_MULTI_SIG_KEY: u16 = 0x124;

/// The date is the packed date of #115: year, ordinal and four calendar flag
/// bits, which are never zero (`node115_date_from_ce_days`, the conversion
/// that `0x3d4f490` makes from milliseconds). `0x5483850` copies the three
/// words into the state as they are (`0x54838c3`).
fn clock(time_ms: u64) -> Option<BlockClock> {
    let at = DateTime::from_timestamp_millis(time_ms.try_into().ok()?)?;
    let date = match node115_date_from_ce_days(at.num_days_from_ce()) {
        0 => return None,
        date => date as i32,
    };
    Some(BlockClock { date, seconds: at.num_seconds_from_midnight(), nanos: at.nanosecond() })
}

/// Read a payload and check that each action in it can be executed. Returns
/// `None` for opaque bytes. This changes nothing.
pub(crate) fn plan(
    payload: &[u8],
    chain: ChainName,
    ledgers: &Ledgers,
) -> Result<Option<Plan>, String> {
    static CURVE: LazyLock<RecoveryContext> = LazyLock::new(|| verification_primitives().curve);
    let mut bundles = Vec::new();
    let mut sub_ms_ns = 0;
    let (time_ms, records) = if let Some(rest) = payload.strip_prefix(&MAGIC) {
        let (time, batch) = rest.split_first_chunk().ok_or("truncated action payload")?;
        let time_ms = u64::from_le_bytes(*time);
        let records = SignedAction::decode_batch(batch).ok_or("malformed action batch")?;
        (time_ms, records)
    } else if let Some(client_payload) = crate::client_block_sync::decode_verified_client_payload(payload) {
        bundles.extend(client_payload.attachments.iter().filter_map(|(_, attachment)| {
            crate::client_block_sync::decode_signed_action_bundle(attachment, &CURVE)
        }));
        if ledgers.started.is_some() {
            // Such a state follows the clock of #115, also through empty blocks.
            if bundles.len() != client_payload.attachments.len() {
                return Err("an attachment cannot be read".into());
            }
            // The millisecond projection would alias a leap second
            // with the next minute. The timer domains cannot represent it.
            if client_payload.timestamp_nanos >= 1_000_000_000 {
                return Err("leap-second block time unsupported on a state file".into());
            }
            sub_ms_ns = client_payload.timestamp_nanos % 1_000_000;
        } else if bundles.is_empty() {
            return Ok(None);
        }
        let records = bundles.iter().flat_map(|bundle| bundle.actions()).collect();
        let secs = u64::try_from(client_payload.timestamp_secs)
            .map_err(|_| "block time out of range".to_owned())?;
        let time_ms = secs
            .checked_mul(1_000)
            .and_then(|ms| ms.checked_add(u64::from(client_payload.timestamp_nanos / 1_000_000)))
            .ok_or("block time out of range")?;
        (time_ms, records)
    } else {
        return Ok(None);
    };
    clock(time_ms).ok_or("block time out of range")?;
    let sent = bundles.iter().map(|bundle| bundles::Bundle {
        broadcaster: bundle.broadcaster,
        nonce: bundle.broadcaster_nonce,
        actions: bundle.actions().count(),
    });
    let sent: Vec<_> = sent.collect();
    let senders: Vec<_> = sent.iter().flat_map(|bundle| vec![bundle.broadcaster; bundle.actions]).collect();
    let mut actions = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let refuse = |reason: &str| format!("action {index}: {reason}");
        let body = NamedAction::parse(record.action).ok_or_else(|| refuse("malformed"))?;
        let name = body.variant().wire_name;
        let (step, multi_sig_plan) = if name == "multiSig" {
            let decoded = DecodedMultiSig::decode(record.action).ok_or_else(|| refuse("malformed"))?;
            let inner_body = NamedAction::parse(decoded.action).ok_or_else(|| refuse("malformed"))?;
            let inner_name = inner_body.variant().wire_name;
            let inner_index = inner_body.variant().index;
            let sig_count = decoded.signatures.len() as u64;
            let (inner_step, inner_unsupported) = if inner_name == "multiSig" {
                (Step::Noop, Some(refuse("nested multiSig is not supported")))
            } else {
                match plan_step(decoded.action, &inner_body, chain, ledgers) {
                    Ok(step) => (step, None),
                    Err(reason) => (Step::Noop, Some(refuse(&reason))),
                }
            };
            (
                inner_step,
                Some(PlannedMultiSig {
                    outer_wire: record.action.to_vec(),
                    inner_index,
                    sig_count,
                    inner_unsupported,
                }),
            )
        } else {
            (plan_step(record.action, &body, chain, ledgers).map_err(|r| refuse(&r))?, None)
        };
        let signer = match record.recover_named_signer(selector(chain), &*CURVE) {
            Ok(signer) => Ok(signer),
            Err(SignedActionError::Signing(error)) => Err(error.tag()),
            Err(SignedActionError::UnsupportedBody) => return Err(refuse("malformed")),
        };
        actions.push(Planned {
            context: record.context(selector(chain)),
            signer,
            known_user: action_class(body.variant().canonical_tag as u16) == Some(SignerClass::KnownUser),
            named: record.vault_address.map(|named| (named, body.variant().index)),
            multi_sig: multi_sig_plan,
            broadcaster: senders.get(index).copied(),
            step,
        });
    }
    Ok(Some(Plan { chain, time_ms, sub_ms_ns, bundles: sent, actions }))
}

fn plan_step(action: &[u8], body: &NamedAction<'_>, chain: ChainName, ledgers: &Ledgers) -> Result<Step, String> {
    let refuse = |reason: &str| reason.to_owned();
    let name = body.variant().wire_name;
    let step = match (name, OrderAction::decode(action)) {
            ("noop", _) => Step::Noop,
            ("approveBuilderFee", _) => approval(&body).ok_or_else(|| refuse("malformed"))?,
            // Its payout needs the begin-block work.
            ("cWithdraw", _) if ledgers.begin_block.bucket_millis != 0 => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::CWithdraw { wei, .. }) => Step::Withdraw { wei },
                    _ => return Err(refuse("malformed")),
                }
            }
            ("cDeposit", _) => match body.user_signed().map(|signed| signed.action) {
                Some(UserAction::CDeposit { wei, .. }) => Step::Deposit { wei },
                _ => return Err(refuse("malformed")),
            },
            // It needs to know the epoch.
            ("tokenDelegate", _) if ledgers.epochs.is_set() => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::TokenDelegate { validator, wei, is_undelegate, .. }) => {
                        Step::Delegate(delegation::Request { validator, wei, is_undelegate })
                    }
                    _ => return Err(refuse("malformed")),
                }
            }
            // As for `tokenDelegate`.
            ("CValidatorAction", _) if ledgers.epochs.is_set() => {
                Step::Validator(validators::Request::decode(action).ok_or_else(|| refuse("malformed"))?)
            }
            ("CSignerAction", _) if ledgers.epochs.is_set() => {
                Step::Signer(signers::decode(action).ok_or_else(|| refuse("malformed"))?)
            }
            // #115 panics without a DEX to credit.
            ("VoteEthDepositAction" | "l1ValidatorVoteBridgeDeposit", _)
                if ledgers.l1_validators.store.is_some() && !ledgers.perps.markets.is_empty() =>
            {
                Step::DepositVote(
                    l1_validators::Request::decode(action).ok_or_else(|| refuse("malformed"))?,
                )
            }
            // The signature is for a contract, and #115 panics if a decision finds
            // no DEX.
            ("ValidatorSignWithdrawalAction" | "VoteEthFinalizedWithdrawalAction", _)
                if ledgers.l1_validators.store.is_some()
                    && !ledgers.perps.markets.is_empty()
                    && canonical_bridge2_address(chain).is_some() =>
            {
                Step::WithdrawalVote(
                    withdrawal_votes::Request::decode(action).ok_or_else(|| refuse("malformed"))?,
                )
            }
            // Arms 30 and 46. Only the signature is for a contract.
            ("SignValidatorSetUpdateAction", _)
                if ledgers.l1_validators.store.is_some() && canonical_bridge2_address(chain).is_some() =>
            {
                Step::ValidatorSetVote(
                    validator_set_votes::Request::decode(action).ok_or_else(|| refuse("malformed"))?,
                )
            }
            // Arm 9: any signer; the signatures inside are checked by `0x36c93c0`.
            ("ForceIncreaseEpochAction", _) if ledgers.l1_validators.store.is_some() => {
                Step::ForceEpoch(force_epoch::Request::decode(action).ok_or_else(|| refuse("malformed"))?)
            }
            // Arm 20.
            ("VoteGlobalAction", _)
                if ledgers.l1_validators.store.is_some()
                    && let Some(choice) = Choice::decode(action) =>
            {
                Step::VoteGlobal(choice)
            }
            // Arm 21.
            ("validatorL1Vote", _)
                if ledgers.l1_votes.is_some()
                    && ledgers.epochs.is_set()
                    && let Some(request) = l1_votes::Request::decode(action) =>
            {
                Step::L1Vote(request)
            }
            // Arm 25.
            ("SetGlobalAction", _)
                if ledgers.l1_validators.store.is_some() && !ledgers.perps.markets.is_empty() =>
            {
                Step::SetGlobal(global_prices::Request::decode(action).ok_or_else(|| refuse("malformed"))?)
            }
            ("VoteEthFinalizedValidatorSetUpdateAction", _) if ledgers.l1_validators.store.is_some() => {
                Step::ValidatorSetVote(
                    validator_set_votes::Request::decode(action).ok_or_else(|| refuse("malformed"))?,
                )
            }
            // #115 panics without a DEX.
            ("usdClassTransfer", _) if !ledgers.perps.markets.is_empty() => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::UsdClassTransfer { amount, to_perp, .. }) => {
                        Step::ClassTransfer { amount: amount.to_owned(), to_perp }
                    }
                    _ => return Err(refuse("malformed")),
                }
            }
            // Arm 66 requires the fee routes of clearinghouse zero.
            ("reserveRequestWeight", _) if ledgers.perps.trading.is_some() => {
                match body.l1_action() {
                    Some(L1Action::ReserveRequestWeight { weight, destination }) => Step::ReserveWeight { weight, destination },
                    _ => return Err(refuse("malformed")),
                }
            }
            // #115 panics without a DEX, or without a token to pay in.
            ("usdSend", _) if !ledgers.perps.markets.is_empty() && !ledgers.spot.tokens.is_empty() => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::UsdSend { destination, amount, time }) => Step::UsdSend(usd::Send {
                        destination: destination.to_owned(),
                        amount: amount.to_owned(),
                        time,
                    }),
                    _ => return Err(refuse("malformed")),
                }
            }
            // #115 panics without a DEX.
            ("withdraw3", _) if !ledgers.perps.markets.is_empty() && let Some(fee) = ledgers.withdraw_fee => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::Withdraw { destination, amount, time }) => Step::Withdraw3 {
                        fee,
                        request: withdraw3::Request {
                            destination: destination.to_owned(),
                            amount: amount.to_owned(),
                            time,
                        },
                    },
                    _ => return Err(refuse("malformed")),
                }
            }
            // As for `usdSend`.
            ("spotSend", _) if !ledgers.perps.markets.is_empty() && !ledgers.spot.tokens.is_empty() => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::SpotSend { destination, token, amount, time }) => {
                        Step::SpotSend(spot_send::Send {
                            destination: destination.to_owned(),
                            token: token.to_owned(),
                            amount: amount.to_owned(),
                            time,
                        })
                    }
                    _ => return Err(refuse("malformed")),
                }
            }
            // `0x2c00460` reads the decimals of a token, as for `spotSend`.
            ("subAccountSpotTransfer", _) if !ledgers.perps.markets.is_empty() && !ledgers.spot.tokens.is_empty() => {
                match body.l1_action() {
                    Some(L1Action::SubAccountSpotTransfer { sub_account_user: account, is_deposit, token, amount }) => {
                        let (token, amount) = (token.to_owned(), amount.to_owned());
                        Step::SubAccountSpotSend(spot_send::SubAccountSend { account, is_deposit, token, amount })
                    }
                    _ => return Err(refuse("malformed")),
                }
            }
            ("evmUserModify", _) => match body.l1_action() {
                Some(L1Action::EvmUserModify { using_big_blocks }) => Step::BigBlocks(using_big_blocks),
                _ => return Err(refuse("malformed")),
            },
            ("stakingLinkDisableTradingUser", _) => match body.user_signed().map(|signed| signed.action) {
                Some(UserAction::StakingLinkDisableTradingUser { trading_user, .. }) => Step::DisableTradingUser(trading_user),
                _ => return Err(refuse("malformed")),
            },
            ("linkStakingUser", _) => match body.user_signed().map(|signed| signed.action) {
                Some(UserAction::LinkStakingUser { user, is_finalize, .. }) => Step::LinkStakingUser { user, is_finalize },
                _ => return Err(refuse("malformed")),
            },
            ("startFeeTrial", _) if ledgers.perps.trading.as_ref().is_some_and(|t| t.fee_tiers.is_some()) => {
                match body.l1_action() {
                    Some(L1Action::StartFeeTrial {
                        perp_cross_base_rate, perp_add_base_rate, spot_cross_base_rate, spot_add_base_rate,
                    }) => Step::StartFeeTrial([
                        perp_cross_base_rate, perp_add_base_rate, spot_cross_base_rate, spot_add_base_rate,
                    ].map(str::to_owned)),
                    _ => return Err(refuse("malformed fee trial")),
                }
            }
            ("claimRewards", _) => match body.l1_action() {
                Some(L1Action::ClaimRewards {}) => Step::ClaimRewards,
                _ => return Err(refuse("malformed")),
            },
            ("registerReferrer", _) => match body.l1_action() {
                Some(L1Action::RegisterReferrer { code }) => Step::RegisterReferrer(code.to_owned()),
                _ => return Err(refuse("malformed")),
            },
            ("setReferrer", _) => match body.l1_action() {
                Some(L1Action::SetReferrer { code }) => Step::SetReferrer(code.to_owned()),
                _ => return Err(refuse("malformed")),
            },
            ("setDisplayName", _) => match body.l1_action() {
                Some(L1Action::SetDisplayName { display_name }) => Step::DisplayName(display_name.to_owned()),
                _ => return Err(refuse("malformed")),
            },
            ("perpDeploy", _) if ledgers.deployment.is_some() => Step::PerpDeploy(
                perp_deploy::Request::decode(action).ok_or_else(|| refuse("unsupported perpDeploy"))?,
            ),
            ("spotDeploy", _) if ledgers.deployment.is_some() => {
                spot_deployment::Request::decode(action).map(Step::SpotDeploy)
                    .or_else(|| spot_token_deployment::Request::decode(action).map(Step::SpotToken))
                    .or_else(|| spot_token_actions::Request::decode(action).map(Step::TokenAction))
                    .ok_or_else(|| refuse("unsupported spotDeploy"))?
            }
            ("spotUser", _) => dusting(action).ok_or_else(|| refuse("malformed"))?,
            // The modes that `0x2c1bcb0`, `0x2c048a0` and `0x2c0e420` pass (RE-010-node115-user-abstraction).
            ("userDexAbstraction" | "userPortfolioMargin" | "userSetAbstraction", _) => {
                let (user, mode) = match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::UserDexAbstraction { user, enabled, .. }) => (user, u8::from(enabled) + 1),
                    Some(UserAction::UserPortfolioMargin { user, enabled, .. }) => (user, 3 * u8::from(enabled) + 1),
                    Some(UserAction::UserSetAbstraction { user, abstraction, .. }) => (user, abstraction as u8),
                    _ => return Err(refuse("malformed")),
                };
                Step::Abstraction { user: Some(user), mode, flag: true }
            }
            // `0x2c1e920` passes 2 and `0x2c15660` the low byte (RE-010-node115-empty-key-handlers).
            ("agentEnableDexAbstraction" | "agentSetAbstraction", _) => match body.l1_action() {
                Some(L1Action::AgentEnableDexAbstraction {}) => Step::Abstraction { user: None, mode: 2, flag: false },
                Some(L1Action::AgentSetAbstraction { abstraction }) => {
                    Step::Abstraction { user: None, mode: abstraction as u8, flag: false }
                }
                _ => return Err(refuse("malformed")),
            },
            ("convertToMultiSigUser", _) => match body.user_signed().map(|signed| signed.action) {
                Some(UserAction::ConvertToMultiSigUser { signers, .. }) => {
                    Step::ConvertMultiSig(multi_sig_users::parse(signers))
                }
                _ => return Err(refuse("malformed")),
            },
            // Removing an agent needs the begin-block work.
            ("approveAgent", _) if ledgers.begin_block.bucket_millis != 0 => {
                match body.user_signed().map(|signed| signed.action) {
                    Some(UserAction::ApproveAgent { agent_address, agent_name, .. }) => Step::ApproveAgent {
                        agent: agent_address,
                        name: agent_name.map(str::to_owned),
                    },
                    _ => return Err(refuse("malformed")),
                }
            }
            // #115 panics without a DEX.
            ("updateLeverage", _) if !ledgers.perps.markets.is_empty() => match body.l1_action() {
                Some(L1Action::UpdateUserLeverage { asset, is_cross, leverage }) if leverage != 0 => {
                    Step::Leverage(leverage::Request { asset, is_cross, leverage })
                }
                _ => return Err(refuse("malformed")),
            },
            ("updateIsolatedMargin", _) if !ledgers.perps.markets.is_empty() => match body.l1_action() {
                Some(L1Action::UpdateIsolatedMargin { asset, ntli, .. }) => {
                    Step::IsolatedMargin(isolated_margin::Request { asset, ntli })
                }
                _ => return Err(refuse("malformed")),
            },
            // The volume of an account is part of the state of trades, and the
            // cancels are begin-block work.
            ("scheduleCancel", _) if ledgers.perps.trading.is_some() && ledgers.begin_block.bucket_millis != 0 => {
                match body.l1_action() {
                    Some(L1Action::ScheduleCancel { time }) => Step::ScheduleCancel(time),
                    _ => return Err(refuse("malformed")),
                }
            }
            ("createSubAccount", _) => match body.l1_action() {
                Some(L1Action::CreateSubAccount { name }) => {
                    Step::SubAccount(sub_accounts::Request::Create { name: name.to_owned() })
                }
                _ => return Err(refuse("malformed")),
            },
            ("subAccountModify", _) => match body.l1_action() {
                Some(L1Action::SubAccountModify { sub_account_user: account, name }) => {
                    Step::SubAccount(sub_accounts::Request::Modify { account, name: name.map(str::to_owned) })
                }
                _ => return Err(refuse("malformed")),
            },
            // #115 panics without a DEX.
            ("subAccountTransfer", _) if !ledgers.perps.markets.is_empty() => match body.l1_action() {
                Some(L1Action::SubAccountTransfer { sub_account_user: account, is_deposit, usd }) => {
                    Step::SubAccount(sub_accounts::Request::Transfer { account, is_deposit, usd })
                }
                _ => return Err(refuse("malformed")),
            },
            // The price and who gets the fee are part of the state of trades.
            ("createVault" | "vaultDistribute" | "vaultModify" | "vaultTransfer", _)
                if ledgers.perps.trading.is_some() =>
            {
                Step::Vault(match body.l1_action() {
                    Some(L1Action::CreateVault { name, description, initial_usd, nonce, max_usdc_fee }) => {
                        let (name, description) = (name.to_owned(), description.to_owned());
                        user_vaults::Request::Create { name, description, initial_usd, nonce, max_usdc_fee }
                    }
                    Some(L1Action::VaultDistribute { vault_address: vault, usd }) => {
                        user_vaults::Request::Distribute { vault, usd }
                    }
                    Some(L1Action::VaultModify { vault_address: vault, allow_deposits, always_close_on_withdraw }) => {
                        user_vaults::Request::Modify { vault, allow_deposits, always_close_on_withdraw }
                    }
                    Some(L1Action::VaultTransfer { vault_address: vault, is_deposit, usd }) => {
                        user_vaults::Request::Transfer { vault, is_deposit, usd }
                    }
                    _ => return Err(refuse("malformed")),
                })
            }
            (_, Some(OrderAction::Cancel { cancels, f: false })) => Step::Cancel(
                cancels.iter().map(|c| (c.asset, OrderId::Numeric(c.oid))).collect(),
            ),
            (_, Some(OrderAction::CancelByCloid { cancels, f: false })) => Step::Cancel(
                cancels.iter().map(|c| (c.asset, OrderId::Client(c.cloid))).collect(),
            ),
            (_, Some(OrderAction::Order { orders, grouping, builder }))
                if !ledgers.perps.markets.is_empty() || orders.first().is_some_and(|o| SPOT_ASSETS.contains(&o.asset)) =>
            {
                Step::Order(
                    perp_ledger::batch(&orders, grouping, builder)
                        .map_err(|reason| refuse(reason))?,
                )
            }
            (_, Some(OrderAction::Modify { modification, a })) if !ledgers.perps.markets.is_empty() => {
                Step::Modify(modify::Request::new(&[modification], a, false).map_err(refuse)?)
            }
            (_, Some(OrderAction::BatchModify { modifies, a })) if !ledgers.perps.markets.is_empty() => {
                Step::Modify(modify::Request::new(&modifies, a, true).map_err(refuse)?)
            }
            _ => return Err(refuse(&format!("{name} is not implemented"))),
        };
    Ok(step)
}

/// The action has one other field, and one encoding for each of its values.
fn dusting(action: &[u8]) -> Option<Step> {
    let is = |opt_out: &bool| {
        let body = NestedAction::SpotUserToggleDusting { opt_out: *opt_out };
        body.encode(ContainerMode::Map).is_ok_and(|bytes| bytes == action)
    };
    [false, true].into_iter().find(is).map(Step::DustingOptOut)
}

fn approval(action: &NamedAction<'_>) -> Option<Step> {
    let UserAction::ApproveBuilderFee { max_fee_rate, builder, .. } = action.user_signed()?.action
    else {
        return None;
    };
    let fee = if max_fee_rate.len() > MAX_TEXT {
        Err(TAG_TOO_LONG)
    } else {
        match builder_fee(max_fee_rate) {
            Ok(fee) => Ok(fee),
            Err(DispatchError::Rejected(tag)) => Err(tag),
            Err(_) => return None,
        }
    };
    Some(Step::ApproveBuilder { builder, fee })
}

/// The 16 addresses of `0x421a520` and `0x421a3c0`.
fn is_hlp(user: &Address) -> bool {
    PROTECTED_VAULT_SET_A.contains(user) || PROTECTED_VAULT_SET_B.contains(user)
}

impl Plan {
    /// Whether a state from a #115 state file has all that these actions need
    /// (`state_start`).
    pub(crate) fn check_started(&self, ledgers: &Ledgers) -> Result<(), String> {
        // 0x54838a6 compares the last word when date and seconds agree.
        // Keep the existing stricter policy of refusing a non-advance.
        let start = ledgers.started.as_ref().ok_or("missing state-file clock")?;
        start.classes()?;
        if (self.time_ms, self.sub_ms_ns) <= (ledgers.replay.time_ms, start.current_ns) {
            return Err("the block time is not after that of the state".into());
        }
        for (index, action) in self.actions.iter().enumerate() {
            let known = match &action.step {
                Step::Noop | Step::BigBlocks(_) | Step::DisplayName(_) | Step::ConvertMultiSig(_) | Step::Cancel(_) => true,
                // A named one needs the volume of the account.
                Step::ApproveAgent { name, .. } => name.is_none(),
                _ => false,
            };
            // Cancels inside a `multiSig` were not compared with #115.
            let nested = action.multi_sig.is_some() && matches!(action.step, Step::Cancel(_));
            if !known || nested || action.named.is_some() {
                return Err(format!("action {index}: it needs more of the state file than hl-node uses"));
            }
        }
        schedule_cancel::precise(self.time_ms, self.sub_ms_ns).map(drop).ok_or_else(|| "block time out of range".into())
    }

    #[cfg(test)]
    pub(crate) fn run(self, ledgers: &mut Ledgers, round: u64) -> Result<Vec<ActionResult>, String> {
        self.run_with_claims(ledgers, (round, round), &mut Vec::new())
    }

    /// Publish the events only after committing the block. After an error
    /// the caller discards both the working ledger and this buffer.
    pub(crate) fn run_with_claims(
        self,
        ledgers: &mut Ledgers,
        (height, round): (u64, u64),
        events: &mut Vec<ClaimEvent>,
    ) -> Result<Vec<ActionResult>, String> {
        // 0x5483850 moves the clock only for a later block time.
        let previous_ms = ledgers.replay.time_ms;
        ledgers.replay.time_ms = previous_ms.max(self.time_ms);
        if let Some(started) = &mut ledgers.started {
            started.previous_ms = previous_ms;
            started.previous_ns = started.current_ns;
            started.current_ns = self.sub_ms_ns;
        }
        let mut clock = clock(ledgers.replay.time_ms).expect("block times are checked in `plan`");
        clock.nanos += self.sub_ms_ns;
        let now = staking_time(ledgers.replay.time_ms).expect("block times are checked in `plan`");
        let new_bucket = begin_block(ledgers, previous_ms, self.time_ms, (now, clock), |l1| l1.begin_block(round, self.chain, clock));
        // Without a period, each block begins one for trades.
        let due = match &mut ledgers.perps.trading {
            Some(trading) if new_bucket || ledgers.begin_block.bucket_millis == 0 => {
                trading.begin_block(ledgers.replay.time_ms)?
            }
            _ => Due::default(),
        };
        let cancel_at_cap = (new_bucket || ledgers.begin_block.bucket_millis == 0)
            && advance(&mut ledgers.perps.oi_caps.cancel_guard, ledgers.replay.time_ms);
        let now_ms = ledgers.replay.time_ms;
        let block_time = perp_ledger::exchange_time(now_ms).ok_or("block time out of range")?;
        let argument = perp_ledger::exchange_time(self.time_ms).ok_or("block time out of range")?;
        let words = [clock.date as u32, clock.seconds, clock.nanos];
        let precise = ExchangeTime::from_words(words).ok_or("block time out of range")?;
        if new_bucket || ledgers.begin_block.bucket_millis == 0 {
            ledgers.perps.prices.renew_post_only(self.chain as u8, precise, height);
        }
        let opening = ledgers.perps.prices.opening(precise, height, ledgers.hardfork.height);
        let refresh_prices = (new_bucket || ledgers.begin_block.bucket_millis == 0)
            && !ledgers.perps.markets.is_empty()
            && ledgers.perps.prices.refresh_is_due(block_time, argument, opening);
        if new_bucket || ledgers.begin_block.bucket_millis == 0 {
            select_fees(ledgers, chain_to_staking_chain(self.chain), previous_ms)?;
            if let Some(deployment) = &mut ledgers.deployment {
                deployment.roll_daily_prices(previous_ms, ledgers.replay.time_ms);
            }
        }
        // `0x5a052ed` does this for the whole block before the first action, so
        // an agent cannot act in the block that approves it, nor a key for a
        // sub-account that the block creates.
        static CURVE: LazyLock<RecoveryContext> = LazyLock::new(|| verification_primitives().curve);
        let actions = self
            .actions
            .into_iter()
            .map(|action| {
                let (who, vault_index) = if let Some(ms) = &action.multi_sig {
                    let who = match action.signer {
                        Err(tag) => Err(tag),
                        Ok(outer) => {
                            let body = NamedAction::parse(&ms.outer_wire)
                                .ok_or_else(|| "malformed".to_owned())?;
                            match resolve_multi_sig(&ms.outer_wire, &body, &action.context, &CURVE, outer, ledgers)
                                .map_err(str::to_owned)?
                            {
                                Err(tag) => Err(tag),
                                Ok(multi_sig_user) => {
                                    if let Some(reason) = &ms.inner_unsupported {
                                        return Err(reason.clone());
                                    }
                                    // `0x5921ef6` -> `0x59221f1`: skips `0x124`; account is
                                    // `multiSigUser` (+3) and nonce ring belongs to `outer` (+0x2b).
                                    Ok(Who { signer: outer, account: multi_sig_user })
                                }
                            }
                        }
                    };
                    (who, ms.inner_index)
                } else {
                    let who = action.signer.and_then(|signer| account(ledgers, signer, action.known_user));
                    // `0x592215f`, after `0x4d907c0`.
                    let who = who.and_then(|who| {
                        let agent = ledgers.agents.owner(&who.signer).is_some();
                        if ledgers.multi_sig.contains(&who.account) && !agent {
                            Err(TAG_MULTI_SIG_KEY)
                        } else {
                            Ok(who)
                        }
                    });
                    (who, action.named.map_or(0, |(_, idx)| idx))
                };
                let who = match (who, action.named) {
                    (Ok(who), Some((named, _))) => {
                        let leader = |address: &Address| ledgers.vaults.get(address).map(|vault| vault.leader);
                        let owner = |address: &Address| ledgers.sub_accounts.owner(address);
                        let assets = || named_assets(&action.step);
                        let named = vault_address::Action {
                            index: vault_index,
                            named,
                            account: who.account,
                            assets,
                        };
                        vault_address::resolve(self.chain, named, ledgers.perps.markets.len(), leader, owner)?
                            .map(|account| Who { account, ..who })
                    }
                    (who, _) => who,
                };
                Ok((who, action))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let native_token = native_token(&ledgers.spot);
        let has_twaps = !ledgers.twaps.tracker.queue.is_empty() || !ledgers.twaps.tracker.users.is_empty()
            || !ledgers.twaps.meta.is_empty();
        let Ledgers { books, perps, replay, builder_approvals, collected_builder_fees, withdrawals, spot, usd_sends, token_ids, settings, agents, delegations, validators, epochs, triggers, scheduled_cancels, bridge, l1_validators, sub_accounts, vaults, multi_sig, quote_tokens, referrals, referral_links, claims, coverage, staking_links, restricted, freeze, disabled_nodes, deployment, l1_votes, l1_to_evm, outcomes, started, spot_trades, .. } = ledgers;
        if let Some(state) = l1_to_evm {
            freeze.attach_transfers(state);
        }
        perps.with_exchange(books, |venue, perps, books| {
            spot_trades.lend(venue);
            venue.opening = opening;
            let time_ms = replay.time_ms;
            if let Some(funding) = perps.trading.as_ref().and_then(|trading| trading.funding.as_ref()) {
                let decimals: Vec<_> = perps.markets.iter().map(|market| market.sz_decimals).collect();
                funding.begin_block(venue, &decimals, due, time_ms)?;
            }
            if cancel_at_cap {
                perp_ledger::cancel_at_cap(venue)?;
            }
            if let Some(started) = started.as_mut().filter(|_| new_bucket) {
                for user in schedule_cancel::take_due(scheduled_cancels, previous_ms, (time_ms, self.sub_ms_ns)) {
                    started.orders.cancel_all(&user)?;
                }
            } else if new_bucket {
                let spot_pairs = deployment
                    .as_ref()
                    .and_then(|d| d.spot_market.as_ref())
                    .map_or(&[][..], |m| &m.pairs.pairs);
                schedule_cancel::expire(
                    scheduled_cancels,
                    venue,
                    books,
                    spot,
                    spot_pairs,
                    triggers,
                    previous_ms,
                    time_ms,
                )?;
            }
            if refresh_prices {
                global_prices::refresh(venue, block_time, triggers.iter().next().is_some())?;
            }
            // A registration sees fee credits from earlier fills in this very block.
            std::mem::swap(venue.live.referrals(), referrals);
            referral_links.load(collected_builder_fees, venue, chain_to_staking_chain(self.chain) as u8);
            let mut state = State {
                height,
                time_ms,
                replay,
                books,
                perps,
                venue,
                scheduled_cancels,
                triggers,
                claims,
                coverage,
                staking_links,
                restricted,
                events,
                approvals: builder_approvals,
                usd_sends,
                token_ids,
                settings,
                agents,
                bridge,
                l1_validators,
                sub_accounts,
                vaults,
                multi_sig,
                quote_tokens,
                l1_to_evm,
                freeze,
                disabled_nodes,
                l1_votes,
                outcomes,
                started,
                deployment,
                spot_trades,
                has_twaps,
                chain: self.chain,
                staking: Staking {
                    chain: chain_to_staking_chain(self.chain),
                    now,
                    native_token,
                    withdrawals,
                    delegations,
                    validators,
                    epochs,
                    spot,
                },
            };
            let results = bundles::run(self.bundles, actions, clock, &mut state);
            std::mem::swap(state.venue.live.referrals(), referrals);
            referral_links.store(collected_builder_fees, state.venue);
            state.spot_trades.take_back(state.venue);
            let results = results?;
            // #115 cancels those of the market. Stored ones do not name it.
            if state.triggers.iter().any(|order| state.venue.live.closed.contains(&order.user)) {
                return Err("trigger orders of a closed position are not implemented".into());
            }
            Ok(results)
        })
    }
}

/// The assets that `0x4d90ba0` reads of an action for a vault, or its tag.
fn named_assets(step: &Step) -> Result<Result<Vec<u32>, u16>, String> {
    let too_long = Err(vault_address::TAG_TOO_LONG);
    Ok(match step {
        // `0x4d90bf3` gives no DEX, and the vault actions only the first.
        Step::Noop | Step::ScheduleCancel(_) | Step::DustingOptOut(_) | Step::Vault(_) => Ok(Vec::new()),
        Step::Cancel(rows) if rows.len() > vault_address::MAX_ROWS => too_long,
        Step::Cancel(rows) => Ok(rows.iter().map(|(asset, _)| *asset).collect()),
        Step::Order(batch) => {
            Ok(batch.rows.iter().map(|row| u32::from_le_bytes(row[32..36].try_into().expect("four bytes"))).collect())
        }
        Step::Modify(request) if request.is_batch && request.len() > vault_address::MAX_ROWS => too_long,
        Step::Modify(request) => Ok(request.assets().collect()),
        Step::Leverage(request) => Ok(vec![request.asset]),
        Step::IsolatedMargin(request) => Ok(vec![request.asset]),
        // Class 2 is refused before.
        _ => return Err("the assets of this action for a vault are not known".into()),
    })
}

/// The key that signed, and the account that it acts for.
#[derive(Clone, Copy, Debug)]
struct Who {
    signer: Address,
    account: Address,
}

/// `0x4d907c0` and `0x55fedb0`.
fn account(ledgers: &Ledgers, signer: Address, known_user: bool) -> Result<Who, u16> {
    let exists = |user| {
        ledgers.perps.balances.contains_key(user) || ledgers.spot.user_states.contains_key(user)
    };
    let account = if !known_user {
        signer
    } else if let Some(owner) = ledgers.agents.owner(&signer) {
        owner
    } else if exists(&signer) {
        signer
    } else {
        return Err(STATUS_UNKNOWN_USER);
    };
    Ok(Who { signer, account })
}

/// The handlers of the five abstraction actions up to the class setter
/// `0x2c767d0`, and the setter's checks. A class transition refuses the block.
fn abstraction(state: &State<'_>, caller: Address, user: Option<Address>, mode: u8, flag: bool) -> Result<ActionResult, String> {
    // The central entries resolve a vault override (`0x2a8ab70`) and a
    // sub-account alias (+0x3ca0) of the caller, which are not reconstructed.
    if state.vaults.get(&caller).is_some() || state.sub_accounts.owner(&caller).is_some() {
        return Err("an abstraction action of a vault or a sub-account is not implemented".into());
    }
    // `0x2c00d20`: another account must be a sub-account of the caller.
    let account = match user {
        Some(user) if user != caller => {
            if state.sub_accounts.owner(&user) != Some(caller) {
                return Ok(ActionResult::Rejected(crate::vault_address::TAG_NOT_THE_OWNER));
            }
            if state.is_restricted(&user) {
                return Err("an abstraction action for a restricted sub-account is not implemented".into());
            }
            user
        }
        _ => caller,
    };
    let deployment = state.deployment.as_ref();
    // Only the setter writes the class; without the inputs every row has class 0.
    let class = deployment.and_then(|d| d.inputs.classes.get(&account).copied()).unwrap_or(0);
    let vault = state.vaults.get(&account).is_some();
    // The deployer checks run only from mode 2 on. A match whose record
    // `0x2c767d0` may skip, or a store hl-node does not keep, refuses the block.
    let deployer = if !vault && mode >= 2 {
        let deployment = deployment.ok_or("the deployers of the account are not known")?;
        let tokens = deployment.spot_market.as_ref().map(|market| &market.pairs.tokens);
        let tokens = tokens.filter(|rows| rows.len() >= state.staking.spot.tokens.len());
        let tokens = tokens.ok_or("the token deployers are not known")?;
        if deployment.hip3_dexes().next().is_some() {
            return Err("an abstraction action with a HIP-3 DEX is not implemented".into());
        }
        if tokens.iter().any(|row| row.deployer == Some(account))
            || deployment.inputs.active_outcome_deployers.contains(&account)
        {
            return Err("an abstraction action of a deployer is not implemented".into());
        }
        false
    } else {
        false
    };
    let facts = account_class::Facts { vault, deployer, class };
    Ok(match account_class::admit(facts, mode, flag) {
        account_class::Outcome::Rejected(tag) => ActionResult::Rejected(tag),
        account_class::Outcome::Unchanged => ActionResult::Applied,
        account_class::Outcome::Transition => return Err("an abstraction transition is not implemented".into()),
    })
}

/// What actions change. `books` has the books of markets that `perps` does not
/// list, and `venue` has the others.
struct State<'a> {
    /// Of this block. #115 counts it up before the actions (`0x5483850`).
    height: u64,
    time_ms: u64,
    replay: &'a mut ReplayLedger,
    books: &'a mut Books<u32>,
    perps: &'a PerpLedger,
    venue: &'a mut Venue,
    scheduled_cancels: &'a mut Tracker,
    triggers: &'a mut TriggerBook,
    claims: &'a mut Claims,
    coverage: &'a mut Coverage,
    staking_links: &'a mut BTreeMap<Address, node115_staking::link_staking_state::Link>,
    restricted: &'a mut BTreeSet<Address>,
    events: &'a mut Vec<ClaimEvent>,
    approvals: &'a mut builder_approval::Users,
    /// Time of the last `usdSend` of each user.
    usd_sends: &'a mut BTreeMap<Address, u64>,
    token_ids: &'a mut TokenIds,
    settings: &'a mut AccountSettings,
    agents: &'a mut Agents,
    bridge: &'a mut Bridge2State,
    l1_validators: &'a mut L1Validators,
    sub_accounts: &'a mut SubAccounts,
    vaults: &'a mut Vaults,
    multi_sig: &'a mut MultiSigUsers,
    /// `quote_token_to_status`, when hl-node knows it.
    quote_tokens: &'a mut Option<QuoteTokenState>,
    /// The queues of the EVM, when hl-node knows what fills them.
    l1_to_evm: &'a mut Option<L1ToEvm>,
    deployment: &'a mut Option<perp_deploy::Deployment>,
    spot_trades: &'a mut SpotTrades,
    has_twaps: bool,
    freeze: &'a mut Freeze,
    disabled_nodes: &'a mut DisabledNodes,
    l1_votes: &'a mut Option<L1Votes>,
    outcomes: &'a mut Option<l1_votes::Outcomes>,
    started: &'a mut Option<Started>,
    chain: ChainName,
    staking: Staking<'a>,
}

impl State<'_> {
    /// The tracker of `validatorL1Vote`, who votes, and what a decided vote changes.
    fn l1_votes(&mut self) -> Result<(&mut L1Votes, l1_votes::Voters<'_>, l1_votes::Targets<'_>), String> {
        let Staking { validators, delegations, epochs, chain, now, spot, native_token, .. } = &mut self.staking;
        let voters = l1_votes::Voters {
            validators,
            delegations,
            limit: epochs.limit,
            members: &self.l1_validators.members,
            chain: *chain,
            now: *now,
        };
        let targets = l1_votes::Targets {
            restricted: self.restricted,
            deployment: self.deployment.as_mut(),
            outcomes: self.outcomes.as_mut(),
            perps: self.perps,
            spot,
            ids: self.token_ids,
            books: self.books,
            quotes: self.quote_tokens.as_ref(),
            validators: self.l1_validators,
            vaults: self.vaults,
            native: *native_token,
            open_pairs: &mut self.spot_trades.open_pairs,
            chain: self.chain,
            venue: self.venue,
            unnamed_orders: self.has_twaps || !self.triggers.is_empty(),
            now: perp_ledger::exchange_time(self.time_ms).ok_or("invalid vote clock")?,
        };
        Ok((self.l1_votes.as_mut().ok_or("unknown votes of the L1")?, voters, targets))
    }

    /// BB(l), 0x2c552f0. Only token zero and the two balances can change.
    fn set_usdc_contract(&mut self, address: Address) -> Result<ActionResult, String> {
        use crate::l1_to_evm::EvmContract;
        use exchange::global_actions::UsdcContractState;
        use node115_assets::{NoopSpotCreditOverflowSink, SpotBalanceRow};

        const ZERO: Address = [0; 20];
        let spot = &mut *self.staking.spot;
        let native = self.staking.native_token.map(|i| i as u64);
        let system = if native == Some(0) { usd::NATIVE_SYSTEM } else { usd::prefixed(0x20, 0) };
        let mut proposal = UsdcContractState::default();
        let records = self.deployment.as_mut().and_then(|d| d.spot_market.as_mut()).and_then(|m| m.records.as_mut());
        let transfers = self.l1_to_evm.as_ref();
        proposal.initial_usdc_evm_system_balance = transfers.map_or(0, |s| s.usdc_limit);
        if address != ZERO {
            // Both snapshots describe token +0x12c. Only membership matters for
            // the duplicate check. Pending requests at +0x5f0 are separate.
            let known = transfers.into_iter().flat_map(|s| s.contracts.iter().map(|(&i, c)| (i, c.address)));
            let deployed = records.as_ref().into_iter().flat_map(|r| r.evm_contracts.iter().map(|(&i, &a)| (i, a)));
            if let Some((i, _)) = known.chain(deployed).find(|&(i, a)| i < spot.tokens.len() && a == address) {
                proposal.contracts.insert(i as u64, (address, 0)); // decimals unused on refusal
            }
        }
        for who in [system, ZERO] {
            let row = spot.user_balance(&who, 0);
            proposal.balances.insert(who, SpotBalanceRow { total: row.total, hold: row.hold, entry_ntl: row.entry_ntl });
        }
        if let Err(error) = proposal.apply(address, spot.tokens.len(), native, &mut NoopSpotCreditOverflowSink) {
            return error.status().map(ActionResult::Rejected).ok_or_else(|| format!("BB(l): {error:?}"));
        }
        let row = spot.user_states.entry(system).or_default().entry(0).or_default();
        row.total = proposal.balances[&system].total;
        row.hold = proposal.balances[&system].hold;
        if address != ZERO {
            spot.user_states.entry(ZERO).or_default().entry(0).or_default().total = proposal.balances[&ZERO].total;
            let state = self.l1_to_evm.get_or_insert_with(L1ToEvm::default);
            self.freeze.attach_transfers(state);
            let (address, extra_decimals) = proposal.contracts[&0];
            state.contracts.insert(0, EvmContract { address, extra_decimals });
            if let Some(records) = records {
                records.evm_contracts.insert(0, address);
            }
        }
        // Unsetting retains the contract and its decimals.
        if let Some(state) = self.l1_to_evm.as_mut() {
            state.usdc_limit = proposal.initial_usdc_evm_system_balance;
        }
        Ok(ActionResult::Applied)
    }

    /// The setter `0x2bf2a60`, for the trackers `d` and `v`.
    fn set_hard_policy(&mut self, policy: HardPolicy, clock: BlockClock, moves: &mut Moves) -> Result<(), String> {
        match policy.tracker {
            XxName::D => {
                let dex = self.venue.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let (validators, bridge) = (&mut *self.l1_validators, &mut *self.bridge);
                let house = &mut dex.clearinghouse;
                l1_validators::set_member_fraction(validators, bridge, house, self.staking.spot, moves, clock, policy)
            }
            XxName::V => {
                let (votes, voters, targets) = self.l1_votes()?;
                votes.set_signer_fraction(policy.fraction, voters.members, voters.now, targets)
            }
            XxName::L | XxName::A => Err("the trackers of hash signatures are not known".into()),
        }
    }
}

/// Whether `0x3bf61d0` can find a price for a token: only the base of a spot pair has one.
fn in_pair<'a>(deployment: Option<&'a perp_deploy::Deployment>, books: &'a Books<u32>) -> impl Fn(usize) -> bool + 'a {
    let market = deployment.and_then(|deployment| deployment.spot_market.as_ref());
    move |token| match market {
        Some(market) => market.pairs.tokens.get(token).is_some_and(|row| !row.listed.is_empty()),
        // Books without the pairs do not say what they trade.
        None => books.iter().any(|(&asset, _)| asset >= crate::spot_orders::FIRST_SPOT_ASSET),
    }
}

/// `0x3bf61d0` for the native token, as [`Route`] has it.
fn native_price(token: Option<usize>, claims: &Claims, in_pair: impl Fn(usize) -> bool) -> Option<Option<u64>> {
    let token = token?;
    match claims.prices.valuation.get(&token) {
        Some(&price) => Some(Some(price)),
        None => (!in_pair(token)).then_some(None),
    }
}

pub(crate) struct Staking<'a> {
    pub(crate) chain: StakingChain,
    pub(crate) now: JailingTime,
    pub(crate) native_token: Option<usize>,
    pub(crate) withdrawals: &'a mut WithdrawalQueueState,
    pub(crate) delegations: &'a mut DelegationState,
    pub(crate) validators: &'a mut ValidatorLifecycleState,
    pub(crate) epochs: &'a EpochTracker,
    pub(crate) spot: &'a mut SpotClearinghouse,
}

/// The block clock in the form of the staking queue.
pub(crate) fn staking_time(time_ms: u64) -> Option<JailingTime> {
    let at = DateTime::from_timestamp_millis(time_ms.try_into().ok()?)?;
    Some(JailingTime::new(at.num_days_from_ce(), at.num_seconds_from_midnight(), at.nanosecond()))
}

/// The state has a native token from the registration of this name
/// (`0x2c51f41`), which a second token cannot have.
pub(crate) fn native_token(spot: &SpotClearinghouse) -> Option<usize> {
    spot.tokens.iter().position(|token| token.name == "HYPE")
}

/// `0x54c7b10`, which `0x54b66b0` calls after the funding and before the
/// payouts. It does not read a balance.
fn select_fees(ledgers: &mut Ledgers, chain: StakingChain, previous_ms: u64) -> Result<(), String> {
    let now_ms = ledgers.replay.time_ms;
    let Some(trading) = &mut ledgers.perps.trading else {
        return Ok(());
    };
    if !fee_tiers::is_due(chain, previous_ms, now_ms) {
        return Ok(());
    }
    let supply = native_token(&ledgers.spot).and_then(|token| ledgers.spot.token_to_max_supply.get(&token)).copied();
    let level = |user: &Address| {
        // 0x54c3538..0x54c3769. A completed link counts the staking
        // account's delegation once, on its trading peer.
        let source = match ledgers.staking_links.get(user) {
            Some(link) if link.tag == 1 => &link.peer,
            Some(link) if link.tag == 2 => return 0.0,
            _ => user,
        };
        fee_tiers::stake_level(chain, delegation::delegated(&ledgers.delegations, source), supply)
    };
    let users = ledgers.perps.balances.keys().chain(ledgers.spot.user_states.keys()).copied().collect();
    let carry = trading.select_fees(
        &users, &ledgers.sub_accounts, level, now_ms, &mut ledgers.referral_links, &ledgers.spot_trades,
    )?;
    // 0x54c85ab..0x54c85e5, after the last batch.
    if carry != 0 {
        let total = ledgers.spot.token_fees_collected.entry(0).or_default();
        *total = total.saturating_add(carry);
    }
    Ok(())
}

const DAY_MS: u64 = 86_400_000;

/// `0x5483850` does this work before the actions of the first block in each
/// period. Staking withdrawals that are due go to the spot balance
/// (`0x54bc780`). Its other parts act on state that is not kept here, or need
/// the books and come after this. Returns whether a period began.
fn begin_block(
    ledgers: &mut Ledgers,
    previous_ms: u64,
    time_ms: u64,
    (now, clock): (JailingTime, BlockClock),
    publish: impl FnOnce(&mut L1Validators) -> Option<u64>,
) -> bool {
    let guard = &mut ledgers.begin_block;
    let Some(bucket) = time_ms.checked_div(guard.bucket_millis) else {
        return false;
    };
    if bucket <= guard.last_bucket {
        return false;
    }
    guard.last_bucket = bucket;
    // `0x2bdf996`: a round that is open already (`0x9e`) is dropped
    // (`0x2c94f00`) and the block goes on.
    if let Some(epoch) = publish(&mut ledgers.l1_validators) {
        let _ = ledgers.bridge.open_signature_round(epoch);
    }
    for agent in ledgers.agents.begin_block(previous_ms, ledgers.replay.time_ms, clock.nanos % 1_000_000) {
        // The nonces stay if the key has used an account of its own.
        if !ledgers.replay.usage.contains_key(&agent) {
            ledgers.replay.rings.remove(&agent);
        }
    }
    // `0x54bcae1`, which comes after the payouts, also if there are none.
    ledgers.validators.prune_jail_votes(now);
    ledgers.validators.prune_jail_times(now);
    // `0x2be5ce0`, the next step there.
    if let Some(votes) = &mut ledgers.l1_votes {
        votes.begin_block(time_ms, now);
    }
    // `0x2be5ebb`: the next one, if the previous block was on an earlier day.
    if previous_ms / DAY_MS < time_ms / DAY_MS
        && let Some(outcomes) = &mut ledgers.outcomes
    {
        outcomes.new_day();
    }
    // `0x54c03d3`: near the end, and on every path to the return. Nothing else
    // in this function reads what it changes.
    let Ledgers { bridge, l1_validators, replay, .. } = &mut *ledgers;
    let at = BridgeTime::new(clock.date, clock.seconds, clock.nanos);
    bridge.settle_deposits(&l1_validators.members, replay, at);
    let Some(token) = native_token(&ledgers.spot) else {
        return true;
    };
    for paid in ledgers.withdrawals.drain_mature_withdrawals(now) {
        let balances = ledgers.spot.user_states.entry(paid.user).or_default();
        // `0x3bfa910`. `0x3bf61d0` finds no price without a spot pair, and the
        // entry value then stays as it is.
        let _saturated = balances
            .entry(token)
            .or_default()
            .apply_delta(token, false, paid.wei, false, |_| None)
            .expect("a credit saturates");
    }
    true
}

impl Staking<'_> {
    /// `0x2c16460` and `0x2c697a0`. Nothing here requires a stake.
    pub(crate) fn withdraw(&mut self, user: Address, wei: u64) -> Result<(), u16> {
        if wei >= STAKING_LIMIT {
            return Err(TAG_STAKING_LIMIT);
        }
        if self.native_token.is_none() {
            return Err(TAG_NO_NATIVE_TOKEN);
        }
        if wei == 0 {
            return Err(TAG_NOTHING_TO_WITHDRAW);
        }
        let queue = &mut *self.withdrawals;
        let locked = queue.long_term_lockups.get(&user).is_some_and(|until| self.now < *until);
        let balance = queue.user_balances.get(&user).copied().unwrap_or(0);
        // `0x3c3bda0` compares all the stake of the user, then the queue counts
        // its rows and compares the part that is not delegated.
        let delegated = self.delegations.user_total_delegated(&user);
        let stake = balance.checked_add(delegated).map(|all| all.saturating_sub(queue.pending_wei(&user)));
        if !locked && stake.is_none_or(|stake| wei > stake) {
            queue.long_term_lockups.remove(&user);
            return Err(TAG_INSUFFICIENT_WITHDRAW_BALANCE);
        }
        queue.queue_withdrawal(self.chain, self.now, user, wei).map(drop).map_err(|e| e.native_tag())
    }

    /// `0x2c060b0` and `0x2c68bb0`
    pub(crate) fn delegate(&mut self, user: Address, request: delegation::Request) -> Result<Result<(), u16>, String> {
        if request.wei >= STAKING_LIMIT {
            return Ok(Err(TAG_STAKING_LIMIT));
        }
        if self.native_token.is_none() {
            return Ok(Err(TAG_NO_NATIVE_TOKEN));
        }
        delegation::run(self.delegations, self.withdrawals, self.epochs, self.chain, self.now, user, request)
    }

    /// `0x2c0f350` and `0x2c77640`
    fn validator(&mut self, user: Address, request: validators::Request) -> Result<Result<(), u16>, String> {
        let context = validators::Context {
            stakes: self.delegations,
            queue: self.withdrawals,
            epochs: self.epochs,
            chain: self.chain,
            now: self.now,
            native_token: self.native_token.is_some(),
        };
        validators::run(self.validators, context, user, request)
    }

    /// `0x2c17820` and `0x2c3d2e0`. Accounts have no class here, so nothing is
    /// prepared before it.
    pub(crate) fn deposit(&mut self, user: Address, wei: u64) -> Result<(), u16> {
        // `0x245b670` asks for the token before the amount is read.
        let token = self.native_token.ok_or(TAG_NO_NATIVE_TOKEN)?;
        if wei >= STAKING_LIMIT {
            return Err(TAG_STAKING_LIMIT);
        }
        if wei == 0 {
            return Err(TAG_NOTHING_TO_DEPOSIT);
        }
        let balance = self.spot.user_states.get_mut(&user).and_then(|rows| rows.get_mut(&token));
        let balance = balance.ok_or(TAG_SPOT_BALANCE)?;
        let held = balance.hold.checked_add(wei).filter(|&held| held <= balance.total);
        let held = held.ok_or(TAG_SPOT_BALANCE)?;
        let queue = &mut *self.withdrawals;
        let staked = queue.user_balances.entry(user).or_default();
        if queue.long_term_lockups.get(&user).is_some_and(|until| self.now < *until) {
            return Err(TAG_LONG_TERM_STAKING_LOCKED);
        }
        queue.long_term_lockups.remove(&user);
        *staked = staked.checked_add(wei).ok_or(TAG_OVERFLOW)?;
        // The debit takes the amount from the total and from the hold. As for
        // payouts, there is no price.
        balance.hold = held;
        balance.apply_delta(token, true, wei, false, |_| None).map(drop).map_err(|_| TAG_SPOT_BALANCE)
    }
}

impl Step {
    /// The reducing arms at 0x36c30f0 that this runner admits.
    fn bypasses_restriction(&self) -> bool {
        match self {
            Step::Cancel(_) | Step::ScheduleCancel(_) => true,
            Step::Order(batch) => batch.rows.iter().all(|row| row[0x36] != 0),
            Step::Modify(request) => request.bypasses_restriction(),
            _ => false,
        }
    }
}

impl Planned {
    fn run(
        self,
        who: Result<Who, u16>,
        clock: BlockClock,
        state: &mut State<'_>,
    ) -> Result<ActionResult, String> {
        // Only the nonce belongs to the key. Below, the signer is the account.
        let Who { signer: key, account: signer } = match who {
            Ok(who) => who,
            Err(tag) => return Ok(ActionResult::Rejected(tag)),
        };
        // Trigger orders are kept without their asset, so the check that #115
        // makes first cannot be made. Only this account's own trigger orders
        // refuse the block, as cancelling or modifying them is not implemented.
        let own_trigger = |id: &OrderId| match id {
            OrderId::Numeric(oid) => state.triggers.get(*oid).is_some_and(|order| order.user == signer),
            OrderId::Client(id) => {
                state.triggers.iter().any(|order| order.user == signer && order.cloid == Some(*id))
            }
        };
        if matches!(&self.step, Step::Cancel(rows) if rows.iter().any(|(_, id)| own_trigger(id))) {
            return Err("cancelling a trigger order is not implemented".into());
        }
        if matches!(&self.step, Step::Modify(request) if request.ids().any(own_trigger)) {
            return Err("modifying a trigger order is not implemented".into());
        }
        let weight = match &self.step {
            Step::Noop
            | Step::ApproveBuilder { .. }
            | Step::Withdraw { .. }
            | Step::Deposit { .. }
            | Step::ClassTransfer { .. }
            | Step::UsdSend(_)
            | Step::ReserveWeight { .. }
            | Step::Withdraw3 { .. }
            | Step::SpotSend(_)
            | Step::PerpDeploy(_)
            | Step::SpotDeploy(_)
            | Step::SpotToken(_)
            | Step::TokenAction(_)
            | Step::SubAccountSpotSend(_)
            | Step::BigBlocks(_)
            | Step::DisplayName(_)
            | Step::StartFeeTrial(_)
            | Step::ClaimRewards
            | Step::LinkStakingUser { .. }
            | Step::DisableTradingUser(_)
            | Step::RegisterReferrer(_)
            | Step::SetReferrer(_)
            | Step::DustingOptOut(_)
            | Step::ApproveAgent { .. }
            | Step::Leverage(_)
            | Step::IsolatedMargin(_)
            | Step::ScheduleCancel(_)
            | Step::Delegate(_)
            | Step::Validator(_)
            | Step::Signer(_)
            | Step::DepositVote(_)
            | Step::SubAccount(_)
            | Step::Vault(_)
            | Step::ConvertMultiSig(_)
            | Step::Abstraction { .. }
            | Step::WithdrawalVote(_)
            | Step::ValidatorSetVote(_)
            // `0x36c5a80` weighs arm 9 as one.
            | Step::ForceEpoch(_)
            | Step::VoteGlobal(_)
            | Step::L1Vote(_)
            | Step::SetGlobal(_) => ActionWeight::ONE,
            Step::Cancel(rows) => ActionWeight::from_count(rows.len() as u64),
            Step::Order(batch) => ActionWeight::from_count(batch.rows.len() as u64),
            // 1 for a `modify`.
            Step::Modify(request) => ActionWeight::from_count(request.len() as u64),
        };
        let weight = match &self.multi_sig {
            Some(ms) => weight.multi_sig(ms.sig_count),
            None => weight,
        };
        let replay = &mut *state.replay;
        let had_row = replay.usage.contains_key(&signer);
        if let Some(started) = state.started.as_mut() {
            // `0x5484961..0x5484b65`, before the action counts as an attempt: the account
            // is a signer (`0x3c3d240`), or the bundle comes from a broadcaster.
            let sent = self.broadcaster.is_some_and(|sender| started.broadcasters.contains(&sender));
            if !had_row && !sent && !started.signers.contains(&signer) {
                return Ok(ActionResult::Rejected(action_dispatch::checks::MISSING_USER));
            }
            if !replay.rings.contains_key(&key) {
                started.new_rings.push(key);
            }
        }
        let mut usage = replay.usage.get(&signer).copied().unwrap_or_default();
        let admitted = ReplayAdmission {
            counters: &mut replay.counters,
            ring: replay.rings.entry(key).or_default(),
            signer,
            usage: &mut usage,
        }
        .admit(&self.context, clock, weight);
        if had_row || usage != ExpiryUsage::default() {
            replay.usage.insert(signer, usage);
            if let Some(started) = state.started.as_mut().filter(|_| !had_row) {
                started.new_usage.push(signer);
            }
        }
        if let Err(error) = admitted {
            return Ok(ActionResult::Rejected(error.tag()));
        }
        // Restrictions take effect during dispatch, after nonce admission.
        // The block-wide signer resolution above cannot see earlier writes.
        if !state.restricted.is_empty() && !self.step.bypasses_restriction() && state.is_restricted(&signer) {
            return Ok(ActionResult::Rejected(action_dispatch::admission::PRIOR_KEY_REJECT_CODE));
        }
        let mut moves = Moves::new();
        let result = match self.step {
            Step::Noop => ActionResult::Noop,
            Step::Cancel(rows) if rows.len() > MAX_CANCELS => ActionResult::Rejected(TAG_TOO_LONG),
            Step::Cancel(rows) if state.started.is_some() => {
                state.cancel_in_file(&signer, rows, [clock.date as u32, clock.seconds, clock.nanos])?
            }
            Step::Cancel(rows) if state.is_frozen(&signer, rows.iter().map(|(asset, _)| *asset)) => {
                ActionResult::Rejected(FROZEN_TOKEN)
            }
            Step::Cancel(rows) => {
                if rows.iter().any(|&(asset, id)| state.has_unsupported_links(&signer, asset, id)) {
                    return Err("cancelling an order with these links is not implemented".into());
                }
                // `0x5568890..0x55688b9`, whatever becomes of the rows.
                if is_hlp(&signer) {
                    state.venue.hlp_cancel = Some([clock.date as u32, clock.seconds, clock.nanos]);
                }
                ActionResult::Cancelled(
                    rows.into_iter()
                        .map(|(asset, id)| state.cancel(&signer, asset, id))
                        .collect::<Result<_, _>>()?,
                )
            }
            Step::ApproveBuilder { fee: Err(tag), .. } => ActionResult::Rejected(tag),
            Step::ApproveBuilder { builder, fee: Ok(fee) } => state.approve(signer, builder, fee)?,
            Step::DisableTradingUser(trading) => {
                if action_dispatch::selection::check_trading_link(state.staking_links.get(&trading), signer).is_err() {
                    ActionResult::Rejected(0x16f)
                } else {
                    state.restricted.insert(trading);
                    ActionResult::Applied
                }
            }
            Step::LinkStakingUser { user, is_finalize } => {
                match action_dispatch::accounts::apply_staking_link(
                    state.staking_links,
                    &state.staking.withdrawals.user_balances,
                    signer,
                    user,
                    u8::from(is_finalize),
                ) {
                    Ok(()) => ActionResult::Applied,
                    // The wrapper copies the same error word for all five diagnostics.
                    Err(_) => ActionResult::Rejected(0x16f),
                }
            }
            Step::Withdraw { wei } => {
                state.staking.withdraw(signer, wei).map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::Deposit { wei } => {
                state.staking.deposit(signer, wei).map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::Delegate(request) => state
                .staking
                .delegate(signer, request)?
                .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied),
            Step::Validator(request) => state
                .staking
                .validator(signer, request)?
                .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied),
            Step::Signer(action) => {
                let Staking { validators, delegations, epochs, chain, now, .. } = &mut state.staking;
                signers::run(validators, delegations, epochs, *chain, *now, signer, action)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::DepositVote(request) => {
                let dex = state.venue.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let (validators, bridge) = (&mut *state.l1_validators, &mut *state.bridge);
                let house = &mut dex.clearinghouse;
                l1_validators::vote(validators, bridge, house, state.staking.spot, &mut moves, clock, signer, request)
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::WithdrawalVote(request) => {
                withdrawal_votes::run(state.l1_validators, state.bridge, clock, signer, &request)
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::ValidatorSetVote(request) => {
                validator_set_votes::run(state.l1_validators, state.bridge, signer, &request)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::ForceEpoch(request) => {
                force_epoch::run(state.l1_validators, state.bridge, state.chain, &request)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::VoteGlobal(choice) => {
                let (perps, deployment) = (state.perps, state.deployment.as_ref());
                let caps = &mut main_dex(&mut state.venue.ex)?.order_caps;
                let set_at_cap = |assets: &BTreeSet<u32>| {
                    let assets: Vec<_> = assets.iter().copied().collect();
                    let count = |dex| match dex {
                        0 => Some(perps.markets.len()),
                        _ => deployment?.hip3_dexes().nth(dex as usize - 1).map(|slot| slot.clearinghouse.house.metadata.assets.records.len()),
                    };
                    let pairs = deployment.and_then(|d| d.spot_market.as_ref()).map_or(0, |m| m.pairs.pairs.len());
                    let is_spot = |asset| (asset as usize).checked_sub(10_000).is_some_and(|pair| pair < pairs);
                    caps.at_cap = markets_at_cap(&assets, count, is_spot)
                        .map_err(|error| error.status().expect("a refusal has a tag"))?;
                    Ok(())
                };
                let decided = state
                    .freeze
                    .vote(state.disabled_nodes, state.l1_validators, state.bridge, state.l1_to_evm,
                        state.chain, state.height, signer, &choice, set_at_cap);
                match decided {
                    Err(tag) => ActionResult::Rejected(tag),
                    Ok(None) => ActionResult::Applied,
                    Ok(Some(Selected::SetUsdcContract(a))) => state.set_usdc_contract(a)?,
                    Ok(Some(Selected::SetL1TransfersEnabled(enabled))) => {
                        // ii, 0x28d0019. The requestEvmContract gate reads
                        // HyperEvm.l1_transfers_enabled, distinct from evm_enabled.
                        let records = state.deployment.as_mut()
                            .and_then(|d| d.spot_market.as_mut())
                            .and_then(|m| m.records.as_mut())
                            .ok_or("spotDeploy token records are not known")?;
                        records.evm_requests_open = enabled;
                        ActionResult::Applied
                    }
                    Ok(Some(Selected::HardPolicy(policy))) => {
                        state.set_hard_policy(policy, clock, &mut moves)?;
                        ActionResult::Applied
                    }
                }
            }
            Step::L1Vote(request) => {
                let (votes, voters, targets) = state.l1_votes()?;
                votes.run(&request, signer, voters, targets)?.map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::SetGlobal(request) => {
                // `0x36c8430`.
                let epoch = state.l1_validators.epoch();
                let is_validator = epoch.is_some_and(|epoch| epoch.entries.iter().any(|entry| entry.signer == signer));
                let now = perp_ledger::exchange_time(state.time_ms).ok_or("invalid block clock")?;
                let has_triggers = state.triggers.iter().next().is_some();
                request
                    .run(state.venue, is_validator, now, has_triggers)?
                    .map_or_else(ActionResult::Rejected, ActionResult::PricesSet)
            }
            Step::SubAccount(request) => {
                match state.sub_accounts.run(
                    state.venue,
                    state.staking.spot,
                    state.replay,
                    &mut moves,
                    signer,
                    state.time_ms,
                    &request,
                )? {
                    Err(tag) => ActionResult::Rejected(tag),
                    Ok(None) => ActionResult::Applied,
                    Ok(Some(address)) => ActionResult::SubAccountCreated(address),
                }
            }
            Step::Abstraction { user, mode, flag } => abstraction(state, signer, user, mode, flag)?,
            Step::ConvertMultiSig(Err(tag)) => ActionResult::Rejected(tag),
            Step::ConvertMultiSig(Ok(request)) => {
                // As for the fee of a new account, `0x2bfad60`.
                let dex = state.venue.dex_registry.get(Pdi(0)).ok();
                let spot = &*state.staking.spot;
                let known = |user: &Address| {
                    dex.is_some_and(|dex| dex.clearinghouse.funding.accounts.contains_key(user))
                        || spot.user_states.contains_key(user)
                };
                let (vaults, sub_accounts) = (&*state.vaults, &*state.sub_accounts);
                let excluded = |user: &Address| vaults.get(user).is_some() || sub_accounts.owner(user).is_some();
                match state.multi_sig.convert(signer, request, known, excluded) {
                    Ok(()) => ActionResult::Applied,
                    Err(tag) => ActionResult::Rejected(tag),
                }
            }
            Step::Vault(request) => {
                let spot = &mut *state.staking.spot;
                match state.vaults.run(state.venue, state.triggers, state.perps, spot, &mut moves, state.chain, signer, state.time_ms, &request)? {
                    Err(tag) => ActionResult::Rejected(tag),
                    Ok(None) => ActionResult::Applied,
                    Ok(Some(address)) => ActionResult::VaultCreated(address),
                }
            }
            Step::ClassTransfer { amount, to_perp } => {
                let dex = state.venue.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                usd::class_transfer(&mut dex.clearinghouse, state.staking.spot, state.sub_accounts, signer, &amount, to_perp)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::ReserveWeight { weight, destination } => {
                state.reserve_weight(signer, weight, destination.unwrap_or(signer))?
            }
            Step::UsdSend(request) => {
                let dex = state.venue.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let (spot, native) = (&*state.staking.spot, state.staking.native_token);
                let unpaid = state.l1_validators.unpaid.contains(&signer);
                match usd::send(&mut dex.clearinghouse, spot, state.usd_sends, &mut moves, native, (signer, unpaid), &request)? {
                    Err(tag) => ActionResult::Rejected(tag),
                    Ok(0) => ActionResult::Applied,
                    Ok(fee) => {
                        state.venue.pay_fee(fee, state.l1_validators.epoch().as_ref())?;
                        state.l1_validators.unpaid.remove(&signer);
                        ActionResult::Applied
                    }
                }
            }
            Step::Withdraw3 { fee, request } => {
                let (validators, bridge) = (&mut *state.l1_validators, &mut *state.bridge);
                let gate = (fee, state.freeze.stopped(state.l1_to_evm.as_ref()));
                withdraw3::run(state.venue, bridge, validators, state.usd_sends, &mut moves, gate, signer, &request)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            step @ (Step::PerpDeploy(_) | Step::SpotDeploy(_) | Step::SpotToken(_) | Step::TokenAction(_)) => {
                let effective_user = state.effective_user(&signer);
                let deployment = state.deployment.as_mut().ok_or("unknown DEX deployment state")?;
                let dex = state.venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let block = perp_deploy::Block {
                    effective_user,
                    main: &dex.clearinghouse,
                    vaults: state.vaults,
                    staking_links: state.staking_links,
                    chain: state.chain,
                    now: perp_ledger::exchange_time(state.time_ms).ok_or("invalid deployment clock")?,
                    perps: state.perps,
                    sub_accounts: state.sub_accounts,
                    volumes: &state.venue.open_orders.volumes,
                    withdrawals: state.staking.withdrawals,
                    delegations: state.staking.delegations,
                    validators: state.l1_validators,
                };
                let result = match step {
                    Step::PerpDeploy(request) => deployment.apply(
                        request, signer, &block, state.staking.spot, state.quote_tokens.as_ref(),
                    )?,
                    Step::SpotToken(request) => {
                        let result = deployment.register_token(
                            request, signer, &block, state.staking.spot, state.token_ids,
                        )?;
                        // A late fee failure can leave the token in the table.
                        state.staking.native_token = native_token(state.staking.spot);
                        result
                    }
                    Step::SpotDeploy(request) => {
                        let books = (&mut *state.books, state.has_twaps);
                        let quotes = state.quote_tokens.as_mut();
                        match deployment.apply_spot(request, signer, &block, state.staking.spot, quotes, books)? {
                            Ok(pairs) if !pairs.is_empty() => {
                                let spot = (&mut *state.staking.spot, deployment.spot_market.as_ref());
                                let ex = &mut state.venue.ex;
                                Ok(spot_token_actions::cancel_all(ex, state.books, spot, &pairs, state.time_ms)?)
                            }
                            other => other.map(drop),
                        }
                    }
                    Step::TokenAction(request) => {
                        let vaults = &*state.vaults;
                        let accounts = spot_token_actions::Accounts {
                            spot: state.staking.spot,
                            quotes: state.quote_tokens.as_ref(),
                            books: state.books,
                            is_vault: &|user| vaults.get(user).is_some(),
                            has_twaps: state.has_twaps,
                        };
                        match deployment.apply_token(request, signer, &block, accounts)? {
                            Ok(Some(cancels)) => {
                                let spot = (&mut *state.staking.spot, deployment.spot_market.as_ref());
                                Ok(spot_token_actions::cancel(&mut state.venue.ex, state.books, spot, cancels, state.time_ms)?)
                            }
                            other => other.map(drop),
                        }
                    }
                    _ => unreachable!(),
                };
                result.map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::SpotSend(request) => {
                let dex = state.venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let Staking { spot, native_token, .. } = &mut state.staking;
                let unpaid = state.l1_validators.unpaid.contains(&signer);
                // Without a known quote_token_to_status a fee for a new account refuses the block.
                let quote = state.quote_tokens.as_ref().map(|q| &q.status);
                let market = state.deployment.as_ref().and_then(|d| d.spot_market.as_ref());
                let tokens = (*native_token, quote, market);
                let native_price = native_price(*native_token, state.claims, in_pair(state.deployment.as_ref(), state.books));
                let mainnet = state.chain == ChainName::Mainnet;
                let mut route = Route { state: state.l1_to_evm.as_mut(), multi_sig: Some(state.multi_sig), mainnet, native_price };
                let paid = spot_send::send(&dex.clearinghouse, spot, &mut moves, state.token_ids, state.vaults, tokens, (signer, unpaid), &request, &mut route)?;
                if paid == Ok(true) {
                    state.l1_validators.unpaid.remove(&signer);
                }
                paid.map_or_else(ActionResult::Rejected, |_| ActionResult::Applied)
            }
            Step::SubAccountSpotSend(request) => {
                let dex = state.venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?;
                let Staking { spot, native_token, .. } = &mut state.staking;
                let unpaid = |user: &Address| state.l1_validators.unpaid.contains(user);
                let tables = (&*state.token_ids, &*state.vaults, &*state.sub_accounts);
                // As for `spotSend`: a sender with the unpaid mark pays the fee for a
                // new account from a quote token, and paying it clears the sender's mark.
                let quote = state.quote_tokens.as_ref().map(|q| &q.status);
                let market = state.deployment.as_ref().and_then(|d| d.spot_market.as_ref());
                let native_price = native_price(*native_token, state.claims, in_pair(state.deployment.as_ref(), state.books));
                let mainnet = state.chain == ChainName::Mainnet;
                let mut route = Route { state: state.l1_to_evm.as_mut(), multi_sig: Some(state.multi_sig), mainnet, native_price };
                let paid = spot_send::sub_account_send(&dex.clearinghouse, spot, &mut moves, tables, (*native_token, quote, market), unpaid, signer, &request, &mut route)?;
                if paid == Ok(true) {
                    let from = if request.is_deposit { signer } else { request.account };
                    state.l1_validators.unpaid.remove(&from);
                }
                paid.map_or_else(ActionResult::Rejected, |_| ActionResult::Applied)
            }
            // `0x2c1d590`
            Step::BigBlocks(_) if state.started.as_ref().map(|s| s.evm_enabled)
                .or_else(|| state.l1_to_evm.as_ref().map(|s| s.enabled)) == Some(false) => {
                ActionResult::Rejected(TAG_NO_EVM)
            }
            // Payload 2 skips the entry lookup after the enabled check.
            Step::BigBlocks(None) => ActionResult::Applied,
            Step::BigBlocks(Some(on)) => {
                if let Some(started) = state.started {
                    started.evm_users.insert(signer);
                }
                let users = &mut state.settings.big_block_users;
                if on { users.insert(signer) } else { users.remove(&signer) };
                ActionResult::Applied
            }
            Step::StartFeeTrial(rates) => {
                crate::fee_tiers::start_trial(&mut state.venue.live, state.sub_accounts, signer, state.time_ms, rates)?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::ClaimRewards => claim_rewards::apply(state, signer)?,
            Step::RegisterReferrer(code) => {
                // 0x285c730 tests the string length before 0x3c193d0 can read the fee row.
                let reply = referral_code::register(state.venue.live.referrals(), signer, &code);
                reply.error.map_or(ActionResult::Applied, ActionResult::Rejected)
            }
            Step::SetReferrer(code) if code.len() > MAX_TEXT => ActionResult::Rejected(TAG_TOO_LONG),
            Step::SetReferrer(code) => {
                let now = sub_accounts::moment(state.time_ms).ok_or("referral time out of range")?;
                match state.venue.live.assign_referrer(signer, &code, now) {
                    set_referrer::Status::Accepted => ActionResult::Applied,
                    error => ActionResult::Rejected(error as u16),
                }
            }
            Step::DisplayName(name) if name.len() > MAX_TEXT => ActionResult::Rejected(TAG_TOO_LONG),
            Step::DisplayName(name) => {
                match display_name_state::set_name(&mut state.settings.names, signer, name) {
                    NameStatus::Accepted => ActionResult::Applied,
                    refused => ActionResult::Rejected(refused as u16),
                }
            }
            Step::ApproveAgent { agent, name } => {
                let has_account = state.has_account(&agent)?;
                let volume = state.sub_accounts.lend(&[signer]).scaled_volume(signer, &state.venue.open_orders.volumes);
                state
                    .agents
                    .approve_at(state.chain, (state.time_ms, clock.nanos % 1_000_000), signer, volume, (agent, has_account), name.as_deref())?
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            Step::Leverage(request) => leverage::update(state.venue, signer, request)?
                .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied),
            Step::IsolatedMargin(request) => isolated_margin::update(state.venue, signer, request)?
                .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied),
            Step::ScheduleCancel(time) => {
                schedule_cancel::request(state.scheduled_cancels, state.venue, signer, time, state.time_ms)
                    .map_or_else(ActionResult::Rejected, |()| ActionResult::Applied)
            }
            // `0x2ceb570`
            Step::DustingOptOut(out) => {
                let users = &mut state.staking.spot.spot_dusting_opted_out_users;
                match (out, if out { users.insert(signer) } else { users.remove(&signer) }) {
                    (_, true) => ActionResult::Applied,
                    (true, false) => ActionResult::Rejected(TAG_DUSTING_ALREADY_OFF),
                    (false, false) => ActionResult::Rejected(TAG_DUSTING_ALREADY_ON),
                }
            }
            Step::Modify(request) => {
                let results = modify::run(state.venue, state.perps, signer, state.time_ms, &request)?;
                match results {
                    Err(tag) => ActionResult::Rejected(tag),
                    Ok(rows) if request.is_batch => ActionResult::Placed(rows),
                    Ok(rows) => match rows[0] {
                        Ok(_) => ActionResult::Applied,
                        Err(error) => ActionResult::Rejected(error.status().ok_or("an error without a tag")?),
                    },
                }
            }
            Step::Order(batch) if matches!(batch.first_market, Market::Spot(_)) => state.place_spot(signer, &batch)?,
            Step::Order(batch) => {
                let builders = state.builder_terms(&signer, &batch)?;
                std::mem::swap(&mut state.venue.ex.builder_approvals, state.approvals);
                let placed = perp_ledger::place(state.venue, state.perps, signer, state.time_ms, &batch, &builders);
                std::mem::swap(&mut state.venue.ex.builder_approvals, state.approvals);
                placed?.map_or_else(ActionResult::Rejected, ActionResult::Placed)
            }
        };
        state.count(moves);
        Ok(result)
    }
}

impl State<'_> {
    /// 0x550fbdf then 0x55f5cc0. The signer pays even for another
    /// user's reservation. Only the destination needs an existing ust row.
    fn reserve_weight(&mut self, signer: Address, weight: u64, to: Address) -> Result<ActionResult, String> {
        const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
        if weight >= LIMIT {
            return Ok(ActionResult::Rejected(0x154));
        }
        if !self.replay.has_ust_row(&to) {
            return Ok(ActionResult::Rejected(0x36));
        }
        let Some(cost) = weight.checked_mul(500).filter(|&n| n < LIMIT) else {
            return Ok(ActionResult::Rejected(0x154));
        };
        let house = main_dex(&mut self.venue.ex)?;
        if usd::withdrawable(house, signer)? < cost {
            return Ok(ActionResult::Rejected(0x35));
        }
        let balance = &mut house.funding.accounts.entry(signer).or_default().cross_balance;
        *balance = balance.saturating_sub_unsigned(cost);
        // 0x55f5df9 calls the routes even for zero, without a validator split.
        self.venue.route_fee(cost as i64)?;
        let total = self.replay.reserved(&to).saturating_add(weight);
        self.replay.set_reserved(to, total);
        Ok(ActionResult::Applied)
    }

    /// Add what an action moved to the `cumLedger` of the users.
    fn count(&mut self, moves: Moves) {
        for made in &moves {
            let user = match *made {
                crate::cum_ledger::Move::Usd(u, _)
                | crate::cum_ledger::Move::Cents(u, _)
                | crate::cum_ledger::Move::Spot { user: u, .. } => u,
            };
            self.replay.ensure_ust_row(user);
        }
        let in_pair = in_pair(self.deployment.as_ref(), self.books);
        self.coverage.apply(self.claims, self.staking.spot, in_pair, moves);
    }

    /// 0x2a8ab70 follows up to two vault leaders. Only a miss on the
    /// first lookup falls back to the sub-account index at +0x3ca0.
    fn effective_user(&self, user: &Address) -> Address {
        match self.vaults.get(user) {
            Some(vault) => self.vaults.get(&vault.leader).map_or(vault.leader, |parent| parent.leader),
            None => self.sub_accounts.owner(user).unwrap_or(*user),
        }
    }

    fn is_restricted(&self, user: &Address) -> bool {
        self.restricted.contains(user) || self.restricted.contains(&self.effective_user(user))
    }

    /// An order action whose first row is a spot order. The central entry `0x2c168e0` checks the
    /// markets, then the frozen tokens; the consumer of spot orders does the rest.
    fn place_spot(&mut self, user: Address, batch: &Batch) -> Result<ActionResult, String> {
        if self.started.is_some() {
            return Err("spot orders after a state file are not implemented".into());
        }
        let is_vault = |user: &Address| self.vaults.get(user).is_some();
        if is_vault(&user) {
            return Err("a spot order of a vault is not implemented".into());
        }
        if self.deployment.as_ref().is_some_and(|d| d.hip3_dexes().next().is_some()) && spot_trades::assets(batch).any(|asset| asset >= SPOT_ASSETS.end) {
            return Err("a spot order with one of a HIP-3 DEX is not implemented".into());
        }
        let market = self.deployment.as_ref().and_then(|deployment| deployment.spot_market.as_ref());
        let market = market.ok_or("the spot market is not known")?;
        if let Err(tag) = spot_trades::select(batch, market.pairs.pairs.len(), self.perps.markets.len())? {
            return Ok(ActionResult::Rejected(tag));
        }
        if self.is_frozen(&user, spot_trades::assets(batch)) {
            return Ok(ActionResult::Rejected(FROZEN_TOKEN));
        }
        if self.perps.trading.as_ref().is_none_or(|trading| trading.fee_tiers.is_none()) {
            return Err("the fees of spot trades are not known".into());
        }
        let context = self.venue.opening.apply(self.perps.order_context(user, self.time_ms)?);
        let mut spot = spot_trades::Spot {
            trades: self.spot_trades,
            market,
            quotes: self.quote_tokens.as_ref().ok_or("quote_token_to_status is not known")?,
            balances: self.staking.spot,
            books: self.books,
            prices: &self.claims.prices.entry,
        };
        let placed = spot.place(self.venue, &context, batch, is_vault)?;
        if placed.is_ok() {
            // `0x3bf61d0` prices a token by its book. hl-node does not know the new price.
            for asset in spot_trades::assets(batch).filter(|asset| SPOT_ASSETS.contains(asset)) {
                let base = market.pairs.pairs[(asset - SPOT_ASSETS.start) as usize].base;
                self.claims.prices.valuation.remove(&base);
            }
        }
        Ok(placed.map_or_else(ActionResult::Rejected, ActionResult::Placed))
    }

    /// `0x2c202b0`, for actions that name markets: a frozen account can do nothing
    /// in a spot pair that has the token on either side.
    fn is_frozen(&self, user: &Address, mut assets: impl Iterator<Item = u32>) -> bool {
        let Some(market) = self.spot_market().filter(|market| !market.frozen.is_empty()) else {
            return false;
        };
        let user = self.effective_user(user);
        let frozen = |token| market.frozen.get(token).is_some_and(|users| users.contains(&user));
        assets.any(|asset| {
            let pair = asset.checked_sub(10_000).and_then(|index| market.pairs.pairs.get(index as usize));
            pair.is_some_and(|pair| frozen(&pair.base) || frozen(&pair.quote))
        })
    }

    fn spot_market(&self) -> Option<&spot_deployment::SpotMarketInputs> {
        self.deployment.as_ref()?.spot_market.as_ref()
    }

    fn has_account(&self, user: &Address) -> Result<bool, String> {
        let dex = self.venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?;
        Ok(dex.clearinghouse.funding.accounts.contains_key(user)
            || self.staking.spot.user_states.contains_key(user))
    }

    /// What decides about the builder fee of an order of `user`. An error refuses the block.
    fn builder_terms(&self, user: &Address, batch: &Batch) -> Result<perp_ledger::BuilderTerms, String> {
        let mut spot_users = BTreeSet::new();
        if let Some(builder) = &batch.builder {
            if self.vaults.get(user).is_some() {
                return Err("a builder fee on an order of a vault is not implemented".into());
            }
            if !builder.shares.is_empty() {
                // A share can go to any account of any DEX, and here only the main one is known.
                if self.deployment.as_ref().is_some_and(|d| d.hip3_dexes().next().is_some()) {
                    return Err("shares of a builder fee with a HIP-3 DEX are not implemented".into());
                }
                spot_users = self.staking.spot.user_states.keys().copied().collect();
            }
        }
        // `0x59308b0` reads the index of the sub-accounts (+0x3ca0) and nothing else.
        let owner = self.sub_accounts.owner(user).unwrap_or(*user);
        Ok(perp_ledger::BuilderTerms { owner, spot_users })
    }

    /// `0x55f43a0`. A removal is not checked against the balance.
    fn approve(&mut self, user: Address, builder: Address, fee: u64) -> Result<ActionResult, String> {
        if fee != 0 {
            if self.perps.markets.is_empty() {
                // #115 panics without a DEX.
                return Err("approving a builder needs a perpetual DEX".into());
            }
            let dex = self.venue.dex_registry.get(Pdi(0)).map_err(|e| format!("{e:?}"))?;
            let account = dex.clearinghouse.funding.accounts.get(&builder);
            // The summary in #115 adds positions.
            if account.is_some_and(|account| account.positions.values().any(|p| p.size != 0)) {
                return Err("approving a builder with a position is not implemented".into());
            }
            if account.map_or(0, |account| account.cross_balance) < MIN_BUILDER_BALANCE {
                return Ok(ActionResult::Rejected(TAG_BUILDER_BALANCE));
            }
        }
        Ok(match builder_approval::approve(self.approvals, user, builder, fee) {
            Status::Accepted => ActionResult::Applied,
            refused => ActionResult::Rejected(refused as u16),
        })
    }

    /// Whether a cancel of `(asset, id)` would follow links that this state
    /// cannot. #115 follows them all (`0x23cdb30`, `0x23cdf70`,
    /// `RE-010-i3919-linked-cancel`). Here a link to a stored trigger order is
    /// refused, as these are kept without their links, and so are all links in a
    /// book whose market is unknown and children that are met twice.
    fn has_unsupported_links(&self, user: &Address, asset: u32, id: OrderId) -> bool {
        let (book, known) = if self.perps.lists(asset) {
            (self.venue.perp_books.get(&PerpAsset(asset.into())), true)
        } else {
            (self.books.get(&asset), self.spot_pair(asset))
        };
        let Some(book) = book else { return false };
        let first = match id {
            OrderId::Numeric(oid) => book.get_order(oid),
            OrderId::Client(cloid) => book.get_order_by_cloid(user, cloid),
        };
        let mut pending: Vec<u64> = first.map(|order| order.oid).into_iter().collect();
        let mut seen = BTreeSet::new();
        while let Some(oid) = pending.pop() {
            let Some(order) = book.get_order(oid).filter(|order| &order.user == user) else { continue };
            let links = || order.parent_oid.iter().chain(&order.peer_oid).chain(&order.child_oids);
            let stored = |oid: &u64| self.triggers.get(*oid).is_some_and(|order| &order.user == user);
            if !seen.insert(oid) || links().any(stored) || (!known && links().next().is_some()) {
                return true;
            }
            pending.extend(&order.child_oids);
        }
        false
    }

    /// A cancel of orders of the state file. #115 looks up the assets of all rows first. Then it
    /// asks if a token is frozen (`0x5551140`) and if the account may use the markets
    /// (`0x5551540`). The rest is in `0x5568930` and `0x556f420`: the time of the last HLP
    /// cancel, whatever becomes of the rows, and the cancels.
    fn cancel_in_file(&mut self, user: &Address, rows: Vec<(u32, OrderId)>, now: [u32; 3]) -> Result<ActionResult, String> {
        let owner = self.effective_user(user);
        let started = self.started.as_mut().ok_or("no state file")?;
        let classes = started.classes.as_mut().ok_or("no classes of the accounts")?;
        let orders = &mut started.orders;
        let mut places = Vec::with_capacity(rows.len());
        for (asset, id) in rows {
            match orders.place(asset)? {
                Ok(Place::Spot(pair)) if classes.is_closed(pair) => return Ok(ActionResult::Rejected(TAG_NO_SPOT)),
                Ok(place) => places.push((place, id)),
                Err(tag) => return Ok(ActionResult::Rejected(tag)),
            }
        }
        if places.iter().any(|(place, _)| orders.is_frozen(&owner, *place)) {
            return Ok(ActionResult::Rejected(FROZEN_TOKEN));
        }
        // A spot pair has no class.
        if places.iter().any(|(place, _)| matches!(place, Place::Perp(_))) {
            if let Err(tag) = classes.admit(user) {
                return Ok(ActionResult::Rejected(tag));
            }
        }
        if is_hlp(user) {
            self.venue.hlp_cancel = Some(now);
        }
        let cancelled = places.into_iter().map(|(place, id)| orders.cancel(user, place, id));
        Ok(ActionResult::Cancelled(cancelled.collect::<Result<_, _>>()?))
    }

    /// Whether `asset` is a pair of the stored spot market.
    fn spot_pair(&self, asset: u32) -> bool {
        let pairs = self.deployment.as_ref().and_then(|d| d.spot_market.as_ref()).map_or(0, |m| m.pairs.pairs.len());
        asset.checked_sub(FIRST_SPOT_ASSET).is_some_and(|index| (index as usize) < pairs)
    }

    fn cancel(
        &mut self,
        user: &Address,
        asset: u32,
        id: OrderId,
    ) -> Result<Result<u64, CancelError>, String> {
        if self.perps.lists(asset) {
            return perp_ledger::cancel(self.venue, user, asset, id);
        }
        // The pair of the book tells which balance the order holds.
        if self.spot_pair(asset) {
            let Some(book) = self.books.get(&asset) else { return Ok(Err(CancelError::NotFound)) };
            let order = match id {
                OrderId::Numeric(oid) => book.get_order(oid),
                OrderId::Client(id) => book.get_order_by_cloid(user, id),
            };
            let oid = match order {
                Some(order) if &order.user == user => order.oid,
                Some(_) => return Ok(Err(CancelError::WrongOwner)),
                None => return Ok(Err(CancelError::NotFound)),
            };
            let pairs = self.deployment.as_ref().and_then(|d| d.spot_market.as_ref()).map_or(&[][..], |m| &m.pairs.pairs);
            let spot = (&mut *self.staking.spot, pairs);
            spot_orders::cancel(&mut self.venue.ex, self.books, spot, user, asset, (oid, 2), self.time_ms)?;
            return Ok(Ok(oid));
        }
        let sink = &mut NoopOverflowSink;
        let removed = match id {
            OrderId::Numeric(oid) => self.books.cancel_order(&asset, user, oid, sink),
            OrderId::Client(id) => self.books.cancel_by_cloid(&asset, user, id, sink),
        };
        Ok(removed.map(|order| order.oid))
    }
}

type UsageRow = (Address, (u64, Option<(i32, (u32, u32))>));

impl ReplayLedger {
    #[cfg(test)]
    pub fn sample() -> Self {
        let last_charge = clock(1_700_000_000_123);
        let mut rings = BTreeMap::new();
        rings.insert([1; 20], NonceRing::from_deserialized(vec![2, 3]).unwrap());
        // A refused first nonce leaves an empty ring.
        rings.insert([4; 20], NonceRing::new());
        Self {
            time_ms: 1_700_000_000_456,
            counters: ReplayCounters { attempts: 5, admitted: 6 },
            rings,
            usage: BTreeMap::from([([7; 20], ExpiryUsage { weight: 8, last_charge })]),
            reserved: BTreeMap::new(),
        }
    }

    /// All zero bytes when no block has carried actions.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Local extension. 0xff is reserved by the leading bincode u64.
        // A ledger without reservations keeps its exact old bytes.
        if !self.reserved.is_empty() {
            out.push(0xff);
        }
        put(&mut out, (self.time_ms, (self.counters.attempts, self.counters.admitted)));
        put(
            &mut out,
            self.rings
                .iter()
                .map(|(user, ring)| (*user, ring.iter().collect()))
                .collect::<Vec<(Address, Vec<u64>)>>(),
        );
        put(
            &mut out,
            self.usage
                .iter()
                .map(|(user, usage)| {
                    let charged = usage.last_charge.map(|at| (at.date, (at.seconds, at.nanos)));
                    (*user, (usage.weight, charged))
                })
                .collect::<Vec<UsageRow>>(),
        );
        if !self.reserved.is_empty() {
            put(&mut out, self.reserved.iter().map(|(&user, &n)| (user, n)).collect::<Vec<_>>());
        }
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let has_reserves = input.first() == Some(&0xff);
        if has_reserves {
            *input = &input[1..];
        }
        let (time_ms, (attempts, admitted)) = take(input)?;
        clock(time_ms).ok_or("block time out of range")?;
        let rings = take::<Vec<(Address, Vec<u64>)>>(input)?
            .into_iter()
            .map(|(user, nonces)| match NonceRing::from_deserialized(nonces) {
                Ok(ring) => Ok((user, ring)),
                Err(error) => Err(format!("{error:?}")),
            })
            .collect::<Result<_, _>>()?;
        let usage: BTreeMap<_, _> = take::<Vec<UsageRow>>(input)?
            .into_iter()
            .map(|(user, (weight, charged))| {
                let last_charge =
                    charged.map(|(date, (seconds, nanos))| BlockClock { date, seconds, nanos });
                (user, ExpiryUsage { weight, last_charge })
            })
            .collect();
        let mut reserved = BTreeMap::new();
        if has_reserves {
            let rows = take::<Vec<(Address, u64)>>(input)?;
            if rows.is_empty() {
                return Err("empty request reservations".into());
            }
            for (user, n) in rows {
                if n == 0 || !usage.contains_key(&user) || reserved.last_key_value().is_some_and(|(prev, _)| *prev >= user) {
                    return Err("invalid request reservation".into());
                }
                reserved.insert(user, n);
            }
        }
        Ok(Self { time_ms, counters: ReplayCounters { attempts, admitted }, rings, usage, reserved })
    }
}

#[cfg(test)]
mod tests {
    mod begin_block_active;
    mod bundles;
    mod cap_markets_vote;
    mod failed_transfer_vote;
    mod transfer_switch_vote;
    mod usdc_votes;
    mod claim_rewards;
    mod disable_trader;
    mod fee_service;
    mod hard_policy;
    mod halt_market;
    mod link_staking;
    mod builder_fees;
    mod linked_trades;
    mod post_only;
    mod register_referrer;
    mod reserve_weight;
    mod set_global;
    mod set_referrer;
    mod spot_orders;
    mod state_clocks;
    mod state_orders;

    use super::*;
    use crate::fee_tiers::FeeTiers;
    use crate::funding::Funding;
    use crate::perp_ledger::PerpMarket;
    use crate::sub_accounts::Request;
    use crate::trades::{TradeTerms, Trading};
    use action_wire::user::orders::{Grouping, Modification, Order, OrderType, Quantity, TimeInForce};
    use clearinghouse::margin_user_state::MarginTier;
    use clearinghouse::spot_clearinghouse::SpotBalance;
    use exchange::perp_trade_limits::TradeTier;
    use node115_assets::{Px, Side, Sz};
    use node115_base::bucket_guard::BucketGuard;
    use node115_fees::selection::VipRow;
    use node115_orderbook::{Book, BookKind};
    use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
    use node115_orderbook::relations::{OrderRelations, link_peers};
    use node115_orderbook::tif_name_codec::Tif;
    use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};

    const USER: Address = [7; 20];

    #[test]
    fn a_multi_sig_action_is_rejected_before_its_account() {
        use action_wire::user::{MultiSigEnvelope, MultiSigPayload};
        let named = include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv");
        let inner = |index: &str| -> Vec<u8> {
            let row = named.lines().find(|row| row.starts_with(&format!("{index}\t"))).unwrap();
            let hex = row.split('\t').nth(4).unwrap();
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
        };
        let curve = &verification_primitives().curve;
        let context = ActionContext { chain: ChainSelector::Testnet, nonce: 1, vault_address: None, expires_after: None };
        let check = |action: &[u8], outer_signer, signer| {
            let payload = MultiSigPayload { payload_multi_sig_user: [2; 20], outer_signer };
            let envelope = MultiSigEnvelope {
                signature_chain_id_le: [0; 32],
                signatures: &[],
                payload,
                msgpack_action: action,
            };
            let wire = envelope.encode().unwrap();
            multi_sig(&wire, &NamedAction::parse(&wire).unwrap(), &context, curve, signer)
        };
        let (noop, vote, nested) = (inner("0"), inner("20"), inner("52"));
        // No account is in the tracker.
        assert_eq!(check(&noop, USER, USER), Ok(0x123));
        // The signer has to be the one that the action names.
        assert_eq!(check(&noop, [8; 20], USER), Ok(0x12b));
        // Only classes 2 and 3 (`0x4d90fa2`), and no multiSig in a multiSig.
        assert_eq!(check(&vote, USER, USER), Ok(0x121));
        assert_eq!(check(&nested, [8; 20], USER), Ok(0x121));
        assert_eq!(check(&vote, [8; 20], USER), Ok(0x12b));
    }

    /// Run these steps in one block, each for the given signer.
    fn steps(ledgers: &mut Ledgers, rows: Vec<(Address, Step)>) -> Vec<ActionResult> {
        let time_ms = ledgers.replay.time_ms.max(1_735_689_600_000) + 1_000;
        let context = |nonce| ActionContext {
            chain: ChainSelector::Testnet,
            nonce,
            vault_address: None,
            expires_after: None,
        };
        let plan = |(index, (signer, step)): (usize, (Address, Step))| Planned {
            context: context(time_ms + index as u64),
            signer: Ok(signer),
            known_user: false,
            named: None,
            multi_sig: None,
            broadcaster: None,
            step,
        };
        let actions = rows.into_iter().enumerate().map(plan).collect();
        Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions }.run(ledgers, 1).unwrap()
    }

    const APPLIED: ActionResult = ActionResult::Applied;

    const OWNER: Address = [0xa0; 20];
    const AGENT: Address = [0xa1; 20];
    /// 2025-01-01T00:00:00Z
    const START: u64 = 1_735_689_600_000;

    /// An account, and a begin block for each second.
    fn with_owner() -> Ledgers {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        ledgers.begin_block.bucket_millis = 1_000;
        for user in [OWNER, USER] {
            ledgers.spot.user_states.entry(user).or_default();
        }
        ledgers
    }

    /// One block with the known-user checks used by the fixtures below.
    fn at(ledgers: &mut Ledgers, time_ms: u64, rows: Vec<(Address, u64, Step)>) -> Vec<ActionResult> {
        try_at(ledgers, time_ms, rows).unwrap()
    }

    fn try_at(
        ledgers: &mut Ledgers,
        time_ms: u64,
        rows: Vec<(Address, u64, Step)>,
    ) -> Result<Vec<ActionResult>, String> {
        let plan = |(signer, nonce, step)| Planned {
            context: ActionContext {
                chain: ChainSelector::Testnet,
                nonce,
                vault_address: None,
                expires_after: None,
            },
            signer: Ok(signer),
            known_user: matches!(step, Step::BigBlocks(_) | Step::ClaimRewards | Step::RegisterReferrer(_) | Step::SetReferrer(_)),
            named: None,
            multi_sig: None,
            broadcaster: None,
            step,
        };
        let actions = rows.into_iter().map(plan).collect();
        Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions }.run(ledgers, 1)
    }

    fn approve(agent: Address, name: Option<&str>) -> Step {
        Step::ApproveAgent { agent, name: name.map(str::to_owned) }
    }

    const UNKNOWN: ActionResult = ActionResult::Rejected(0x5b);

    #[test]
    fn an_agent_acts_for_its_owner_from_the_next_block() {
        let mut ledgers = with_owner();
        let act = |nonce| (AGENT, nonce, Step::BigBlocks(Some(true)));
        let rows = vec![act(START), (OWNER, START, approve(AGENT, None)), act(START + 1)];
        assert_eq!(at(&mut ledgers, START, rows), [UNKNOWN, APPLIED, UNKNOWN]);
        // A refused signer has not used its nonce.
        assert!(!ledgers.replay.rings.contains_key(&AGENT));
        assert_eq!(at(&mut ledgers, START, vec![act(START)]), [APPLIED]);
        assert_eq!(ledgers.settings.big_block_users, [OWNER].into());

        // The nonces are those of the key, and the owner can use the same one.
        let rows = vec![act(START), (OWNER, START + 1, Step::BigBlocks(Some(false))), act(START + 1)];
        assert_eq!(at(&mut ledgers, START, rows), [ActionResult::Rejected(0xcd), APPLIED, APPLIED]);
        assert_eq!(ledgers.replay.rings.keys().copied().collect::<Vec<_>>(), [OWNER, AGENT]);
        // Other actions are those of the key itself.
        let rows = vec![(AGENT, START + 2, Step::DisplayName("agent".into()))];
        assert_eq!(at(&mut ledgers, START, rows), [APPLIED]);
        assert!(ledgers.settings.names.contains_key(&AGENT));
    }

    #[test]
    fn an_expired_action_of_an_agent_is_charged_to_the_owner() {
        let mut ledgers = with_owner();
        at(&mut ledgers, START, vec![(OWNER, START, approve(AGENT, None))]);
        let expired = Planned {
        multi_sig: None,
        broadcaster: None,
            context: ActionContext {
                chain: ChainSelector::Testnet,
                nonce: START,
                vault_address: None,
                expires_after: Some(START - 1),
            },
            signer: Ok(AGENT),
            known_user: true,
            named: None,
            step: Step::Noop,
        };
        let plan = Plan { chain: ChainName::Testnet, time_ms: START, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![expired] };
        assert_eq!(plan.run(&mut ledgers, 1).unwrap(), [ActionResult::Rejected(0xd0)]);
        assert_eq!(ledgers.replay.usage.keys().copied().collect::<Vec<_>>(), [OWNER]);
    }

    #[test]
    fn a_batch_weighs_as_much_as_its_rows() {
        let order = Order {
            asset: 0,
            is_buy: true,
            price: Quantity::from_atoms(1).unwrap(),
            size: Quantity::from_atoms(1).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        };
        let row = Modification { oid: OrderId::Numeric(1), order };
        for (rows, is_batch, weight) in [(1, false, 1), (0, true, 1), (3, true, 3)] {
            let mut ledgers = with_owner();
            let context = ActionContext {
                chain: ChainSelector::Testnet,
                nonce: START,
                vault_address: None,
                expires_after: Some(START - 1),
            };
            let step = Step::Modify(modify::Request::new(&vec![row; rows], false, is_batch).unwrap());
            let expired = Planned { context, signer: Ok(OWNER), known_user: true, named: None, multi_sig: None, broadcaster: None, step };
            let plan = Plan { chain: ChainName::Testnet, time_ms: START, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![expired] };
            assert_eq!(plan.run(&mut ledgers, 1).unwrap(), [ActionResult::Rejected(0xd0)]);
            // An expired action is charged five times its weight.
            assert_eq!(ledgers.replay.usage[&OWNER].weight, 5 * weight);
        }
    }

    #[test]
    fn a_replaced_agent_acts_for_six_more_seconds() {
        const NEXT: Address = [0xa2; 20];
        let mut ledgers = with_owner();
        let act = |key, nonce| (key, nonce, Step::BigBlocks(Some(true)));
        at(&mut ledgers, START, vec![(OWNER, START, approve(AGENT, None))]);
        at(&mut ledgers, START, vec![(OWNER, START + 1, approve(NEXT, None))]);
        // Until the first is gone there is no other change.
        let again = vec![(OWNER, START + 2, approve([0xa3; 20], None)), act(AGENT, START), act(NEXT, START)];
        let results = at(&mut ledgers, START + 5_999, again);
        assert_eq!(results, [ActionResult::Rejected(0x173), APPLIED, APPLIED]);
        assert_eq!(ledgers.agents.owner(&AGENT), Some(OWNER));
        let results = at(&mut ledgers, START + 6_000, vec![act(AGENT, START + 1), act(NEXT, START + 1)]);
        assert_eq!(results, [UNKNOWN, APPLIED]);
        assert!(!ledgers.replay.rings.contains_key(&AGENT));
        assert!(ledgers.replay.rings.contains_key(&NEXT));
    }

    #[test]
    fn agents_expire_when_the_hour_changes() {
        const DAY: u64 = 86_400_000;
        let mut ledgers = with_owner();
        let end = START + DAY;
        let name = format!("bot valid_until {end}");
        let rows = vec![(OWNER, START, approve(AGENT, Some(&name))), (USER, START, approve([0xa4; 20], None))];
        assert_eq!(at(&mut ledgers, START, rows), [APPLIED, APPLIED]);
        let act = |nonce| vec![(AGENT, nonce, Step::BigBlocks(Some(true)))];
        // Past its time, but the clocks less 10 seconds are in the same hour.
        for (index, time) in [end - 5_000, end + 9_999].into_iter().enumerate() {
            assert_eq!(at(&mut ledgers, time, act(end + index as u64)), [APPLIED], "{time}");
        }
        // The sweep finds it now, and gives it six seconds.
        assert_eq!(at(&mut ledgers, end + 10_000, act(end + 2)), [APPLIED]);
        assert_eq!(at(&mut ledgers, end + 15_999, act(end + 3)), [APPLIED]);
        assert_eq!(at(&mut ledgers, end + 16_000, act(end + 4)), [UNKNOWN]);
        // The other one has 14 days.
        assert_eq!(ledgers.agents.owner(&[0xa4; 20]), Some(USER));
        let rest = ledgers.agents.encode();
        assert_eq!(Agents::decode(&mut &rest[..]).unwrap(), ledgers.agents);
    }

    #[test]
    fn approvals_are_refused_with_the_tags_of_node_115() {
        let mut ledgers = with_owner();
        let key = |byte| -> Address { [byte; 20] };
        let mut nonce = START;
        let mut one = |ledgers: &mut Ledgers, owner, step| {
            nonce += 1;
            at(ledgers, START, vec![(owner, nonce, step)]).remove(0)
        };
        let rejected = ActionResult::Rejected;
        let long = "a".repeat(101);
        for (agent, name, expected) in [
            (USER, None, rejected(0x55)),
            (key(1), Some(&long[..]), rejected(0x158)),
            (key(1), Some(&long[..17]), rejected(0x56)),
            (key(1), Some("x valid_until y"), rejected(0x57)),
            (key(1), Some("x valid_until 1735689605999"), rejected(0x58)),
            (key(1), Some("x valid_until 1735689606000"), APPLIED),
            (key(1), Some("y"), rejected(0x59)),
            (key(1), None, rejected(0x54)),
            (key(0), Some("y"), rejected(0x5c)),
            (key(2), Some("y"), APPLIED),
            (key(3), Some("z"), APPLIED),
            (key(4), Some("fourth"), rejected(0x5a)),
            (key(5), None, APPLIED),
            (key(0), Some("x"), APPLIED),
            (key(0), Some("y"), rejected(0x173)),
        ] {
            assert_eq!(one(&mut ledgers, OWNER, approve(agent, name)), expected, "{agent:?} {name:?}");
        }
        // Keys are unique among all owners. A perpetual account is an account too.
        assert_eq!(one(&mut ledgers, USER, approve(key(5), None)), rejected(0x54));
        ledgers.perps.balances.insert(key(6), 0);
        assert_eq!(one(&mut ledgers, USER, approve(key(6), None)), rejected(0x55));
        assert_eq!(at(&mut ledgers, START, vec![(key(6), START, Step::BigBlocks(Some(true)))]), [APPLIED]);
    }

    #[test]
    fn volume_allows_more_named_agents() {
        let mut ledgers = traded();
        let mut allowed = |owner, first: u8| {
            let names = (first..).map(|byte| ([byte; 20], format!("agent {byte}")));
            let mut steps = names.map(|(key, name)| approve(key, Some(&name)));
            let mut nonce = START + 10;
            loop {
                nonce += 1;
                match at(&mut ledgers, START, vec![(owner, nonce, steps.next().unwrap())]).remove(0) {
                    ActionResult::Applied => {}
                    refused => break (nonce - START - 11, refused),
                }
            }
        };
        // `OWNER` has traded for more than 100,000 USD, and `AGENT` for one cent less.
        assert_eq!(allowed(OWNER, 20), (23, ActionResult::Rejected(0x5a)));
        assert_eq!(allowed(AGENT, 80), (3, ActionResult::Rejected(0x5a)));
    }

    #[test]
    fn a_multi_sig_user_has_no_vault_or_sub_account_among_its_members() {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        let (vault, sub_account, member) = ([155; 20], [151; 20], [0x60; 20]);
        for user in [USER, vault, sub_account, member] {
            ledgers.spot.user_states.entry(user).or_default();
        }
        ledgers.vaults = Vaults::sample();
        ledgers.sub_accounts = SubAccounts::sample();
        let convert = |members: &[Address]| {
            let authorized_users = members.iter().copied().collect();
            (USER, Step::ConvertMultiSig(Ok(Some(MultiSigSigners { authorized_users, threshold: 1 }))))
        };
        let rows = vec![convert(&[vault]), convert(&[sub_account]), convert(&[member])];
        let rejected = ActionResult::Rejected;
        assert_eq!(steps(&mut ledgers, rows), [rejected(0x129), rejected(0x129), APPLIED]);
        assert_eq!(ledgers.multi_sig.get(&USER).map(|s| s.members.clone()), Some([member].into()));
    }

    #[test]
    fn big_blocks_are_switched_for_one_user_and_back() {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        let set = |user, on| (user, Step::BigBlocks(Some(on)));
        // Repeating a choice is not an error.
        let on = vec![set(USER, true), set(USER, true), set([8; 20], true), set([9; 20], false)];
        assert_eq!(steps(&mut ledgers, on), [APPLIED; 4]);
        assert_eq!(ledgers.settings.big_block_users, [USER, [8; 20]].into());
        assert_eq!(steps(&mut ledgers, vec![set(USER, false)]), [APPLIED]);
        assert_eq!(ledgers.settings.big_block_users, [[8; 20]].into());
        assert!(!ledgers.using_big_blocks);
    }

    #[test]
    fn a_display_name_belongs_to_one_user() {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        let name = |user, text: &str| (user, Step::DisplayName(text.into()));
        let rejected = ActionResult::Rejected;
        let long = "a".repeat(101);
        let rows = vec![
            name(USER, "abc"),
            name([8; 20], "abc"),
            name(USER, "abc"),
            name([8; 20], "ab"),
            name([8; 20], &long),
            name([8; 20], &long[1..]),
            name([8; 20], &long[80..]),
            name([8; 20], &long[81..]),
        ];
        let tags = [0xe4, 0xe4, 0xe3, 0x158, 0xe2, 0xe2].map(rejected);
        let expected = [&[APPLIED][..], &tags, &[APPLIED]].concat();
        assert_eq!(steps(&mut ledgers, rows), expected);
        // An empty name gives the old one up.
        assert_eq!(steps(&mut ledgers, vec![name(USER, ""), name([9; 20], "abc")]), [APPLIED, APPLIED]);
        let names = [([8; 20], long[81..].to_owned()), ([9; 20], "abc".to_owned())];
        assert_eq!(ledgers.settings.names, names.into());
    }

    #[test]
    fn the_dusting_switch_refuses_to_stay_where_it_is() {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        let opt = |user, out| (user, Step::DustingOptOut(out));
        let rejected = ActionResult::Rejected;
        let rows = vec![opt(USER, false), opt(USER, true), opt(USER, true), opt([8; 20], true)];
        assert_eq!(steps(&mut ledgers, rows), [rejected(0x148), APPLIED, rejected(0x147), APPLIED]);
        assert_eq!(steps(&mut ledgers, vec![opt(USER, false)]), [APPLIED]);
        assert_eq!(ledgers.spot.spot_dusting_opted_out_users, [[8; 20]].into());
    }

    /// `total` and `hold` of token 1, and what is staked, after the operation.
    fn staking(
        until: u32,
        operation: impl FnOnce(&mut Staking<'_>) -> Result<(), u16>,
    ) -> (Result<(), u16>, [u64; 3], bool) {
        let at = |seconds| JailingTime::new(1, seconds, 0);
        let mut withdrawals = WithdrawalQueueState::default();
        withdrawals.user_balances.insert(USER, 10);
        withdrawals.long_term_lockups.insert(USER, at(until));
        let mut spot = SpotClearinghouse::default();
        let balance = SpotBalance { total: 10, hold: 3, entry_ntl: 0 };
        spot.user_states.entry(USER).or_default().insert(1, balance);
        let result = operation(&mut Staking {
            chain: StakingChain::Testnet,
            now: at(50),
            native_token: Some(1),
            withdrawals: &mut withdrawals,
            delegations: &mut DelegationState::default(),
            validators: &mut ValidatorLifecycleState::default(),
            epochs: &EpochTracker::default(),
            spot: &mut spot,
        });
        let left = spot.user_balance(&USER, 1);
        let state = [left.total, left.hold, withdrawals.user_balances[&USER]];
        (result, state, withdrawals.long_term_lockups.contains_key(&USER))
    }

    #[test]
    fn a_deposit_leaves_what_is_on_hold() {
        assert_eq!(staking(0, |s| s.deposit(USER, 7)), (Ok(()), [3, 3, 17], false));
        // The balance is read before the lock, which then stays.
        assert_eq!(staking(0, |s| s.deposit(USER, 8)), (Err(0x2d), [10, 3, 10], true));
    }

    #[test]
    fn a_lock_stops_both_ways_until_its_time() {
        let same = [10, 3, 10];
        assert_eq!(staking(51, |s| s.deposit(USER, 7)), (Err(0x141), same, true));
        assert_eq!(staking(51, |s| s.withdraw(USER, 10)), (Err(0x141), same, true));
        // The lock comes before the balance here.
        assert_eq!(staking(51, |s| s.withdraw(USER, 11)), (Err(0x141), same, true));
        assert_eq!(staking(50, |s| s.deposit(USER, 7)), (Ok(()), [3, 3, 17], false));
        assert_eq!(staking(50, |s| s.withdraw(USER, 10)), (Ok(()), same, false));
        assert_eq!(staking(50, |s| s.withdraw(USER, 11)), (Err(0x142), same, false));
    }

    /// 1 USD for 100 lots, in lots.
    fn order(is_buy: bool, price: u64, lots: u64) -> Step {
        order_with(is_buy, price, lots, None)
    }

    fn order_with(is_buy: bool, price: u64, lots: u64, cloid: Option<[u8; 16]>) -> Step {
        let order = Order {
            asset: 0,
            is_buy,
            price: Quantity::from_atoms(price * 10_000).unwrap(),
            size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid,
        };
        Step::Order(perp_ledger::batch(&[order], Grouping::Na, None).unwrap())
    }

    /// `OWNER` and `USER` have each traded 1,000,000 USD at `START`, and both
    /// have an open order. A period is 10 seconds.
    fn traded() -> Ledgers {
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        ledgers.begin_block.bucket_millis = 10_000;
        let perps = &mut ledgers.perps;
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        perps.price_band = 0.5;
        perps.balances = [OWNER, USER, AGENT].map(|user| (user, 1_000_000_000_000)).into();
        let terms = TradeTerms {
            fee_rates: [0.0; 2],
            quote_price: 1.0,
            fee_shares: vec![],
            fee_remainder: [9; 20],
            max_withdraw_leverage: 10,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(0)));
        let rows = vec![
            (OWNER, START, order(false, 10_000, 100_000_000)),
            (USER, START, order(true, 10_000, 100_000_000)),
            // One cent less than needed, without a fraction of one.
            (AGENT, START, order(false, 10_000, 99_999_999)),
            ([8; 20], START, Step::Noop),
            (OWNER, START + 1, order(false, 11_000, 2_000)),
            (USER, START + 1, order(true, 9_000, 2_000)),
        ];
        let results = at(&mut ledgers, START, rows);
        assert!(results.iter().all(|r| !matches!(r, ActionResult::Rejected(_))), "{results:?}");
        ledgers
    }

    const SUB_ACCOUNTS: &str = include_str!("../../../research/work-items/RE-010-i11358-sub-accounts/vectors.tsv");

    /// The address of the next sub-account of `OWNER` after `count` others.
    fn sub_account(count: usize, time_ms: u64) -> Address {
        let row = format!("address\t{}\t{count}\t{time_ms}\t", "a0".repeat(20));
        crate::engine::parse_hex_20(SUB_ACCOUNTS.lines().find_map(|line| line.strip_prefix(&row)).unwrap()).unwrap()
    }

    fn create(name: &str) -> Step {
        Step::SubAccount(Request::Create { name: name.into() })
    }

    fn rename(account: Address, name: Option<&str>) -> Step {
        Step::SubAccount(Request::Modify { account, name: name.map(str::to_owned) })
    }

    fn fund(account: Address, is_deposit: bool, usd: u64) -> Step {
        Step::SubAccount(Request::Transfer { account, is_deposit, usd })
    }

    /// Runs `steps` of one account after `time`, and takes the state from its
    /// stored form before each block.
    fn stored<const N: usize>(ledgers: &mut Ledgers, user: Address, time: u64, steps: [Step; N]) -> Vec<ActionResult> {
        *ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        let rows = (0..).zip(steps).map(|(index, step)| (user, time + 10 + index, step));
        at(ledgers, time, rows.collect())
    }

    #[test]
    fn the_fields_of_sub_account_actions_reach_their_handlers() {
        let mut ledgers = traded();
        let account = [0xc7; 20];
        let actions = [
            L1Action::CreateSubAccount { name: "ab" },
            L1Action::SubAccountModify { sub_account_user: account, name: Some("cd") },
            L1Action::SubAccountModify { sub_account_user: account, name: None },
            L1Action::SubAccountTransfer { sub_account_user: account, is_deposit: true, usd: 7 },
            L1Action::SubAccountTransfer { sub_account_user: account, is_deposit: false, usd: 8 },
        ];
        let bodies = actions.map(|action| action.encode(ContainerMode::Map).unwrap());
        let mut signature = [1; 65];
        signature[64] = 27;
        let sign = |action| SignedAction {
            signature,
            vault_address: None,
            action,
            is_frontend: false,
            nonce: START,
            expires_after: None,
        };
        let payload = encode_payload(START, &bodies.each_ref().map(|body| sign(&body[..]))).unwrap();
        let read = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap().actions;
        let expected = [
            Request::Create { name: "ab".into() },
            Request::Modify { account, name: Some("cd".into()) },
            Request::Modify { account, name: None },
            Request::Transfer { account, is_deposit: true, usd: 7 },
            Request::Transfer { account, is_deposit: false, usd: 8 },
        ];
        assert_eq!(read.len(), expected.len());
        for (action, expected) in read.iter().zip(&expected) {
            assert!(matches!(&action.step, Step::SubAccount(request) if request == expected), "{action:?}");
        }
        ledgers.perps.markets.clear();
        let error = plan(&payload, ChainName::Testnet, &ledgers).unwrap_err();
        assert_eq!(error, "action 3: subAccountTransfer is not implemented");
    }

    #[test]
    fn sub_account_creation_checks_ust_before_volume_and_name() {
        let mut ledgers = traded();
        let taken = crate::sub_accounts::next_address(AGENT, 0, START);
        // A row alone is enough, even without a balance or any charged weight.
        ledgers.replay.ensure_ust_row(taken);
        assert!(!ledgers.spot.user_states.contains_key(&taken));
        assert!(!ledgers.perps.balances.contains_key(&taken));
        assert_eq!(stored(&mut ledgers, AGENT, START, [create("")]), [ActionResult::Rejected(0xe7)]);
        assert!(ledgers.sub_accounts.of(&AGENT).is_empty());
        assert_eq!(ledgers.replay.usage[&taken], ExpiryUsage::default());

        // The same collision also stops an otherwise admissible creation.
        let first = sub_account(0, START);
        ledgers.replay.ensure_ust_row(first);
        assert_eq!(stored(&mut ledgers, OWNER, START, [create("a")]), [ActionResult::Rejected(0xe7)]);
        assert!(ledgers.sub_accounts.of(&OWNER).is_empty());
        assert!(!ledgers.spot.user_states.contains_key(&first));
    }

    #[test]
    fn sub_account_creation_persists_only_the_successful_child_in_ust() {
        let mut ledgers = traded();
        let first = sub_account(0, START);
        let second = sub_account(1, START);
        assert!(!ledgers.replay.has_ust_row(&first));
        let results = stored(&mut ledgers, OWNER, START, [create("a"), create("A")]);
        assert_eq!(results, [ActionResult::SubAccountCreated(first), ActionResult::Rejected(0xe6)]);
        assert!(ledgers.replay.has_ust_row(&first));
        assert!(!ledgers.replay.has_ust_row(&second));
        let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert_eq!(restored.replay.usage[&first], ExpiryUsage::default());
        assert!(!restored.replay.has_ust_row(&second));
        assert!(!restored.replay.rings.contains_key(&first));
    }

    #[test]
    fn an_account_with_enough_volume_creates_sub_accounts() {
        let mut ledgers = traded();
        let rejected = ActionResult::Rejected;
        // The volume comes before the name.
        let long = "a".repeat(101);
        assert_eq!(stored(&mut ledgers, AGENT, START, [create(&long)]), [rejected(0xec)]);
        let first = sub_account(0, START);
        let created = ActionResult::SubAccountCreated;
        let results = stored(&mut ledgers, OWNER, START, [create("Abc"), create("aBC"), create("b")]);
        assert_eq!(results, [created(first), rejected(0xe6), created(sub_account(1, START))]);
        let names = ["", "12345678901234567", &long].map(create);
        assert_eq!(stored(&mut ledgers, OWNER, START + 5, names), [rejected(0xe8), rejected(0xe8), rejected(0x158)]);
        assert_eq!(ledgers.spot.user_states[&first].len(), 0);
        // The address depends on the time, so this one is not the first again.
        let more: [Step; 9] = std::array::from_fn(|i| create(&format!("more {i}")));
        let mut expected: Vec<_> = (2..10).map(|n| created(sub_account(n, START + 1_000))).collect();
        expected.push(rejected(0xe5));
        assert_eq!(stored(&mut ledgers, OWNER, START + 1_000, more), expected);

        let rows = ledgers.sub_accounts.of(&OWNER);
        assert_eq!((rows.len(), rows[0].name.as_str(), rows[1].name.as_str()), (10, "Abc", "b"));
        assert_eq!((rows[1].created_ms, rows[2].created_ms), (START, START + 1_000));
        assert!(ledgers.sub_accounts.of(&AGENT).is_empty());
        // A sub-account is an account, so it cannot become an agent.
        assert_eq!(stored(&mut ledgers, OWNER, START + 2_000, [approve(first, None)]), [rejected(0x55)]);
        // An account with that address comes before the volume (`0x285c8ae`).
        let taken = crate::sub_accounts::next_address(AGENT, 0, START + 3_000);
        ledgers.spot.user_states.insert(taken, Default::default());
        assert_eq!(stored(&mut ledgers, AGENT, START + 3_000, [create(&long)]), [rejected(0xe7)]);
    }

    #[test]
    fn only_the_owner_renames_and_funds_a_sub_account() {
        let mut ledgers = traded();
        let (first, second) = (sub_account(0, START), sub_account(1, START));
        stored(&mut ledgers, OWNER, START, [create("a"), create("b")]);
        let rejected = ActionResult::Rejected;

        let renames = [rename(first, None), rename(second, Some("A")), rename(second, Some("c")), rename(USER, None)];
        let results = stored(&mut ledgers, OWNER, START + 10, renames);
        assert_eq!(results, [APPLIED, rejected(0xe6), APPLIED, rejected(0xeb)]);
        let others = [rename(first, None), rename(first, Some("d")), fund(first, true, 1), fund(first, false, 1)];
        let results = stored(&mut ledgers, USER, START + 10, others);
        assert_eq!(results, [rejected(0xeb), rejected(0xeb), rejected(0xe9), rejected(0xe9)]);
        assert!(ledgers.sub_accounts.of(&USER).is_empty());
        let names: Vec<_> = ledgers.sub_accounts.of(&OWNER).iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["a", "c"]);

        let before = ledgers.perps.balances[&OWNER];
        let amounts = [(true, 5), (true, 0), (true, 0x0ccc_cccc_cccc_cccc), (true, 0x0ccc_cccc_cccc_cccb), (false, 6), (false, 2)];
        let results = stored(&mut ledgers, OWNER, START + 20, amounts.map(|(to, usd)| fund(first, to, usd)));
        let expected = [APPLIED, rejected(0x32), rejected(0x154), rejected(0x34), rejected(0x34), APPLIED];
        assert_eq!(results, expected);
        assert_eq!((ledgers.perps.balances[&OWNER], ledgers.perps.balances[&first]), (before - 3, 3));
        // One without a balance has nothing to give.
        assert_eq!(stored(&mut ledgers, OWNER, START + 30, [fund(second, false, 1)]), [rejected(0x34)]);

        // The owner also moves what it has between its two balances.
        let to_spot = |account: &Address| Step::ClassTransfer {
            amount: format!("0.000002 subaccount:{}", crate::engine::format_hex_20(account)),
            to_perp: false,
        };
        assert_eq!(stored(&mut ledgers, USER, START + 30, [to_spot(&first)]), [rejected(0xeb)]);
        let results = stored(&mut ledgers, OWNER, START + 40, [to_spot(&first), to_spot(&first), to_spot(&USER)]);
        assert_eq!(results, [APPLIED, rejected(0x34), rejected(0xeb)]);
        assert_eq!((ledgers.perps.balances[&OWNER], ledgers.perps.balances[&first]), (before - 3, 1));
        assert_eq!(ledgers.spot.user_states[&first][&0].total, 200);
    }

    /// A key, a nonce, what `vaultAddress` names with the index of the action,
    /// and the step.
    type NamedRow = (Address, u64, Option<(Address, usize)>, Step);

    fn named_at(ledgers: &mut Ledgers, time_ms: u64, rows: Vec<NamedRow>) -> Result<Vec<ActionResult>, String> {
        *ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        let plan = |(signer, nonce, named, step): NamedRow| Planned {
        multi_sig: None,
        broadcaster: None,
            context: ActionContext {
                chain: ChainSelector::Testnet,
                nonce,
                vault_address: named.map(|(address, _)| address),
                expires_after: None,
            },
            signer: Ok(signer),
            known_user: true,
            named,
            step,
        };
        Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions: rows.into_iter().map(plan).collect() }.run(ledgers, 1)
    }

    #[test]
    fn a_key_acts_for_a_sub_account_of_its_account_from_the_next_block() {
        let mut ledgers = traded();
        let first = sub_account(0, START);
        let rejected = ActionResult::Rejected;
        let (spot_user, vault_transfer, usd_send) = (28, 44, 40);
        let dust = || Step::DustingOptOut(true);
        let key = [0x0a; 20];
        // The lookup runs before the block creates the sub-account.
        let rows = vec![
            (OWNER, START + 10, None, create("a")),
            (OWNER, START + 11, None, approve(key, None)),
            (OWNER, START + 12, Some((first, spot_user)), dust()),
        ];
        let results = named_at(&mut ledgers, START, rows).unwrap();
        assert_eq!(results, [ActionResult::SubAccountCreated(first), APPLIED, rejected(7)]);
        assert!(ledgers.spot.spot_dusting_opted_out_users.is_empty());

        let now = START + 11_000;
        let rows = vec![
            (USER, now + 10, Some((first, spot_user)), dust()),
            (OWNER, now + 10, Some((first, spot_user)), dust()),
            // The agent of the owner acts for it too: the switch is already set.
            (key, now + 10, Some((first, spot_user)), dust()),
            (OWNER, now + 11, Some((first, vault_transfer)), Step::Noop),
            (OWNER, now + 12, Some((first, usd_send)), Step::Noop),
            (OWNER, now + 13, Some((USER, spot_user)), dust()),
            (OWNER, now + 14, Some((vault_address::HLP_TESTNET, spot_user)), dust()),
        ];
        let results = named_at(&mut ledgers, now, rows).unwrap();
        let expected = [rejected(0xeb), APPLIED, rejected(0x147), rejected(0xea), rejected(0x15), rejected(7), rejected(0x15)];
        assert_eq!(results, expected);
        assert_eq!(ledgers.spot.spot_dusting_opted_out_users, [first].into());
        // The nonce belongs to the key, which acts for another account.
        assert!(!ledgers.replay.rings.contains_key(&first));
        assert!(ledgers.replay.rings.contains_key(&OWNER));

    }

    #[test]
    fn the_assets_of_an_action_for_a_vault_are_those_of_its_rows() {
        let order = |asset| Order {
            asset,
            is_buy: true,
            price: Quantity::from_atoms(1).unwrap(),
            size: Quantity::from_atoms(1).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        };
        let orders = [order(3), order(1), order(3)];
        let step = Step::Order(perp_ledger::batch(&orders, Grouping::Na, None).unwrap());
        assert_eq!(named_assets(&step), Ok(Ok(vec![3, 1, 3])));
        let row = |asset| Modification { oid: OrderId::Numeric(1), order: order(asset) };
        let modify = |rows: &[Modification], is_batch| Step::Modify(modify::Request::new(rows, false, is_batch).unwrap());
        assert_eq!(named_assets(&modify(&[row(7)], false)), Ok(Ok(vec![7])));
        assert_eq!(named_assets(&modify(&[row(2), row(4)], true)), Ok(Ok(vec![2, 4])));
        let many = vec![row(0); 10_001];
        assert_eq!(named_assets(&modify(&many, true)), Ok(Err(0x158)));
        assert_eq!(named_assets(&modify(&many[1..], true)).map(|assets| assets.map(|a| a.len())), Ok(Ok(10_000)));
        let cancels = |rows| Step::Cancel(vec![(5, OrderId::Numeric(1)); rows]);
        assert_eq!(named_assets(&cancels(10_001)), Ok(Err(0x158)));
        assert_eq!(named_assets(&cancels(2)), Ok(Ok(vec![5, 5])));
        let leverage = Step::Leverage(leverage::Request { asset: 6, is_cross: true, leverage: 2 });
        assert_eq!(named_assets(&leverage), Ok(Ok(vec![6])));
        let margin = Step::IsolatedMargin(isolated_margin::Request { asset: 8, ntli: 1 });
        assert_eq!(named_assets(&margin), Ok(Ok(vec![8])));
        assert_eq!(named_assets(&Step::ScheduleCancel(None)), Ok(Ok(vec![])));
        assert!(named_assets(&Step::Withdraw { wei: 1 }).is_err());
    }

    #[test]
    fn the_leader_acts_for_its_vault_on_the_first_dex() {
        let mut ledgers = traded();
        let rejected = ActionResult::Rejected;
        let (spot_user, cancel) = (28, 3);
        let vault = [0x77; 20];
        ledgers.vaults.insert(vault, OWNER, "v", false);
        let markets = ledgers.perps.markets.len() as u32;
        let now = START + 11_000;
        let cancels = |asset, rows| Step::Cancel(vec![(asset, OrderId::Numeric(99)); rows]);
        let rows = vec![
            (USER, now + 10, Some((vault, spot_user)), Step::DustingOptOut(true)),
            (OWNER, now + 10, Some((vault, spot_user)), Step::DustingOptOut(true)),
            // The assets come before the leader.
            (USER, now + 11, Some((vault, cancel)), cancels(markets, 1)),
            (OWNER, now + 11, Some((vault, cancel)), cancels(0, 10_001)),
            (OWNER, now + 12, Some((vault, cancel)), cancels(markets - 1, 2)),
        ];
        let results = named_at(&mut ledgers, now, rows).unwrap();
        assert_eq!(results[..4], [rejected(0x80), APPLIED, rejected(0x64), rejected(0x158)]);
        assert!(matches!(&results[4], ActionResult::Cancelled(rows) if rows.len() == 2), "{results:?}");
        assert_eq!(ledgers.spot.spot_dusting_opted_out_users, [vault].into());
        // A refused lookup leaves the nonce of the key.
        let again = vec![(OWNER, now + 11, Some((vault, spot_user)), Step::DustingOptOut(false))];
        assert_eq!(named_at(&mut ledgers, now + 20, again).unwrap(), [APPLIED]);
        // No spot pair or second DEX is stored.
        let spot = vec![
            (OWNER, now + 30, Some((vault, cancel)), cancels(10_000, 1)),
            (OWNER, now + 31, Some((vault, cancel)), cancels(110_000, 1)),
        ];
        assert_eq!(named_at(&mut ledgers, now + 30, spot).unwrap(), [rejected(0x195), rejected(0x64)]);
    }

    #[test]
    fn a_vault_address_reaches_the_lookup() {
        let ledgers = traded();
        let body = L1Action::ScheduleCancel { time: None }.encode(ContainerMode::Map).unwrap();
        let mut signature = [1; 65];
        signature[64] = 27;
        let named = [0xc7; 20];
        let signed = SignedAction {
            signature,
            vault_address: Some(named),
            action: &body,
            is_frontend: false,
            nonce: START,
            expires_after: None,
        };
        let payload = encode_payload(START, &[signed]).unwrap();
        let read = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap().actions;
        assert_eq!(read[0].named, Some((named, 18)));
        assert_eq!(read[0].context.vault_address, Some(named));
    }

    #[test]
    fn the_fields_of_a_sub_account_spot_transfer_reach_its_handler() {
        let mut ledgers = traded();
        ledgers.spot.tokens = vec![clearinghouse::spot_clearinghouse::SpotTokenSpec {
            name: "USDC".into(),
            sz_decimals: 2,
            wei_decimals: 8,
        }];
        let account = [0xc7; 20];
        let action = L1Action::SubAccountSpotTransfer { sub_account_user: account, is_deposit: true, token: "USDC", amount: "1.5" };
        let body = action.encode(ContainerMode::Map).unwrap();
        let mut signature = [1; 65];
        signature[64] = 27;
        let signed =
            SignedAction { signature, vault_address: None, action: &body, is_frontend: false, nonce: START, expires_after: None };
        let payload = encode_payload(START, &[signed]).unwrap();
        let read = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap().actions;
        let expected = spot_send::SubAccountSend { account, is_deposit: true, token: "USDC".into(), amount: "1.5".into() };
        assert!(matches!(&read[0].step, Step::SubAccountSpotSend(request) if *request == expected), "{read:?}");
        ledgers.spot.tokens.clear();
        let error = plan(&payload, ChainName::Testnet, &ledgers).unwrap_err();
        assert_eq!(error, "action 0: subAccountSpotTransfer is not implemented");
    }

    #[test]
    fn the_owner_moves_a_token_between_its_spot_balance_and_a_sub_account() {
        use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
        let mut ledgers = traded();
        ledgers.spot.tokens = vec![SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 }];
        let balance = SpotBalance { total: 1_000_000_000, hold: 0, entry_ntl: 0 };
        ledgers.spot.user_states.entry(OWNER).or_default().insert(0, balance);
        let first = sub_account(0, START);
        assert_eq!(stored(&mut ledgers, OWNER, START, [create("a")]), [ActionResult::SubAccountCreated(first)]);
        let send = |account, is_deposit, token: &str, amount: &str| {
            let (token, amount) = (token.to_owned(), amount.to_owned());
            Step::SubAccountSpotSend(spot_send::SubAccountSend { account, is_deposit, token, amount })
        };
        let totals = |ledgers: &Ledgers| [OWNER, first].map(|who| ledgers.spot.user_states[&who].get(&0).map(|b| b.total));
        let rejected = ActionResult::Rejected;
        let long = "1".repeat(101);
        // Ownership comes before the lengths, and they before the token (`0x2c032c0`).
        let others = [send(first, true, &long, "1"), send(USER, true, "USDC", "1")];
        assert_eq!(stored(&mut ledgers, USER, START + 10, others), [rejected(0xe9), rejected(0xe9)]);
        let steps = [
            send(USER, true, "USDC", "1"),
            send(first, true, &long, "1"),
            send(first, true, "USDC", &long),
            send(first, true, "XYZ", "1"),
            send(first, true, "USDC", "10.00000001"),
            send(first, true, "USDC", "1"),
            send(first, false, "USDC", "0.5"),
            send(first, false, "USDC", "0.50000001"),
            send(first, false, "USDC", "0"),
        ];
        let expected = [0xe9, 0x158, 0x158, 0x107, 0x106].map(rejected);
        let expected = [&expected[..], &[APPLIED, APPLIED, rejected(0x106), APPLIED]].concat();
        assert_eq!(stored(&mut ledgers, OWNER, START + 20, steps), expected);
        assert_eq!(totals(&ledgers), [Some(950_000_000), Some(50_000_000)]);
    }

    #[test]
    fn an_unpaid_owner_pays_the_activation_fee_on_a_sub_account_spot_deposit() {
        use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
        let mut ledgers = traded();
        ledgers.spot.tokens = vec![SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 }];
        let balance = SpotBalance { total: 1_000_000_000, hold: 0, entry_ntl: 0 };
        ledgers.spot.user_states.entry(OWNER).or_default().insert(0, balance);
        let first = sub_account(0, START);
        assert_eq!(stored(&mut ledgers, OWNER, START, [create("a")]), [ActionResult::SubAccountCreated(first)]);
        // The owner was made by a deposit and has not paid for its first send yet.
        ledgers.l1_validators.unpaid.insert(OWNER);
        ledgers.quote_tokens = Some(QuoteTokenState { status: [(0, 0)].into(), ..Default::default() });
        let send = Step::SubAccountSpotSend(spot_send::SubAccountSend {
            account: first,
            is_deposit: true,
            token: "USDC".into(),
            amount: "1".into(),
        });
        assert_eq!(stored(&mut ledgers, OWNER, START + 10, [send]), [APPLIED]);
        // 1 USDC moves to the sub-account and 1 USDC pays the fee.
        let totals = [OWNER, first].map(|who| ledgers.spot.user_states[&who].get(&0).map(|b| b.total));
        assert_eq!(totals, [Some(800_000_000), Some(100_000_000)]);
        assert_eq!(ledgers.spot.token_fees_collected.get(&0), Some(&100_000_000));
        assert!(!ledgers.l1_validators.unpaid.contains(&OWNER));
    }

    /// The cents that each action adds to `cumLedger`, through the stored form of the
    /// state: RE-015-i3921-cum-ledger-writers-115.
    #[test]
    fn moves_between_accounts_and_vaults_add_to_cum_ledger() {
        use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
        let mut ledgers = traded();
        let token = |name: &str| SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 };
        ledgers.spot.tokens = vec![token("USDC"), token("PURR")];
        let balance = SpotBalance { total: 1_000_000_000, hold: 0, entry_ntl: 0 };
        ledgers.spot.user_states.insert(OWNER, [(0, balance), (1, balance)].into());
        let first = sub_account(0, START);
        stored(&mut ledgers, OWNER, START, [create("a")]);
        let cents = |ledgers: &Ledgers, users: [Address; 2]| users.map(|user| ledgers.coverage.cents(&ledgers.claims, &user));
        // The trades of `traded` moved no money in or out.
        assert_eq!(cents(&ledgers, [OWNER, first]), [Some(0); 2]);

        // 1.999999 USD is 199 cents, and each transfer is truncated on its own.
        let funds = [(true, 1_999_999), (true, 1_999_999), (false, 9_999), (false, 1_000_000), (true, 0)];
        stored(&mut ledgers, OWNER, START + 10, funds.map(|(to, usd)| fund(first, to, usd)));
        assert_eq!(cents(&ledgers, [OWNER, first]), [Some(-298), Some(298)]);

        let send = |amount: &str| {
            let (destination, amount) = (crate::engine::format_hex_20(&USER), amount.to_owned());
            Step::UsdSend(usd::Send { destination, amount, time: START })
        };
        assert_eq!(stored(&mut ledgers, OWNER, START + 20, [send("12.345678")]), [APPLIED]);
        assert_eq!(cents(&ledgers, [OWNER, USER]), [Some(-1_532), Some(1_234)]);

        let spot = |token: &str, amount: &str| {
            let (token, amount) = (token.to_owned(), amount.to_owned());
            Step::SubAccountSpotSend(spot_send::SubAccountSend { account: first, is_deposit: true, token, amount })
        };
        // A token that no pair trades has no price, and counts as 0.
        assert_eq!(stored(&mut ledgers, OWNER, START + 30, [spot("USDC", "1.5"), spot("PURR", "2")]), [APPLIED, APPLIED]);
        assert_eq!(cents(&ledgers, [OWNER, first]), [Some(-1_682), Some(448)]);

        // The leader pays the fee and the deposit out of its balance, but the deposit
        // adds only to the vault (`0x2c3e27a`, `0x2c3e5a1`, `0x2c3e5be`).
        let request = create_vault("a name", 200_000_000, Some(10_000_000_000));
        let fee = ledgers.perps.balances[&OWNER];
        let result = stored(&mut ledgers, OWNER, START + 40, [Step::Vault(request)]).remove(0);
        let ActionResult::VaultCreated(vault) = result else { panic!("{result:?}") };
        let fee = fee - ledgers.perps.balances[&OWNER] - 200_000_000;
        assert!(fee > 0);
        assert_eq!(cents(&ledgers, [OWNER, vault]), [Some(-1_682 - fee / 10_000), Some(20_000)]);
    }

    /// `subAccounts` lists the rows of the owner, each with the clearinghouseState and
    /// spotClearinghouseState replies of the sub-account (RE-012-i11361-sub-accounts).
    #[test]
    fn sub_accounts_info_nests_the_replies_of_each_sub_account() {
        use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
        let mut ledgers = traded();
        ledgers.spot.tokens = vec![SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 }];
        let balance = SpotBalance { total: 1_000_000_000, hold: 0, entry_ntl: 0 };
        ledgers.spot.user_states.entry(OWNER).or_default().insert(0, balance);
        let (first, second) = (sub_account(0, START), sub_account(1, START));
        stored(&mut ledgers, OWNER, START, [create("desk \"a\""), create("b")]);
        let send = Step::SubAccountSpotSend(spot_send::SubAccountSend {
            account: first,
            is_deposit: true,
            token: "USDC".into(),
            amount: "1.25".into(),
        });
        assert_eq!(stored(&mut ledgers, OWNER, START + 10, [fund(first, true, 3_000_000), send]), [APPLIED, APPLIED]);

        let time = START + 10;
        let reply = |who: &Address, dex: &str| crate::sub_accounts::info_reply(&ledgers, who, dex, time);
        let perp = |who: &Address| crate::clearinghouse_state::json(&ledgers.perps, who, "", time).unwrap();
        let spot = |who: &Address| crate::spot_state::json(&ledgers.spot.tokens, ledgers.spot.user_balances(who)).unwrap();
        let row = |who: &Address, name: &str| crate::sub_accounts::info_row_json(name, who, &OWNER, &perp(who), &spot(who));
        let expected = format!("[{},{}]", row(&first, "desk \"a\""), row(&second, "b"));
        assert_eq!(reply(&OWNER, ""), Ok(expected.clone()));
        // The rows are in the order of creation, and carry what was moved to them.
        let value: serde_json::Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(value[0]["name"], "desk \"a\"");
        assert_eq!(value[0]["master"], crate::engine::format_hex_20(&OWNER));
        assert_eq!(value[0]["subAccountUser"], crate::engine::format_hex_20(&first));
        assert_eq!(value[0]["clearinghouseState"]["withdrawable"], "3.0");
        assert_eq!(value[0]["spotState"]["balances"][0]["total"], "1.25");
        assert_eq!(value[1]["spotState"], serde_json::json!({ "balances": [] }));
        assert_eq!(value[1]["clearinghouseState"]["marginSummary"]["accountValue"], "0.0");
        // A sub-account and an account without rows are null. The DEX is selected first.
        assert_eq!(reply(&first, ""), Ok("null".into()));
        assert_eq!(reply(&USER, ""), Ok("null".into()));
        assert!(reply(&USER, "xyz").is_err());
        assert!(reply(&OWNER, "xyz").is_err());
    }

    #[test]
    fn sub_accounts2_lists_the_dexes_that_each_sub_account_uses() {
        use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
        let mut ledgers = traded();
        ledgers.spot.tokens = vec![SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 }];
        let balance = SpotBalance { total: 1_000_000_000, hold: 0, entry_ntl: 0 };
        ledgers.spot.user_states.entry(OWNER).or_default().insert(0, balance);
        let (first, second) = (sub_account(0, START), sub_account(1, START));
        stored(&mut ledgers, OWNER, START, [create("desk \"a\""), create("b")]);
        let send = Step::SubAccountSpotSend(spot_send::SubAccountSend {
            account: second,
            is_deposit: true,
            token: "USDC".into(),
            amount: "1.25".into(),
        });
        assert_eq!(stored(&mut ledgers, OWNER, START + 10, [fund(first, true, 3_000_000), send]), [APPLIED, APPLIED]);

        let time = START + 10;
        let reply = |ledgers: &Ledgers, who: &Address| crate::sub_accounts::info2_reply(ledgers, who, time);
        let perp = |ledgers: &Ledgers, who: &Address| crate::clearinghouse_state::json(&ledgers.perps, who, "", time).unwrap();
        let spot = |ledgers: &Ledgers, who: &Address| {
            crate::spot_state::json(&ledgers.spot.tokens, ledgers.spot.user_balances(who)).unwrap()
        };
        // Only the sub-account with a cross balance has the first DEX. No abstraction is written.
        let main = perp(&ledgers, &first);
        let expected = format!(
            "[{},{}]",
            crate::sub_accounts::info2_row_json("desk \"a\"", &first, &OWNER, &[("", &main)], &spot(&ledgers, &first), 0),
            crate::sub_accounts::info2_row_json("b", &second, &OWNER, &[], &spot(&ledgers, &second), 0),
        );
        assert_eq!(reply(&ledgers, &OWNER), Ok(expected.clone()));
        let value: serde_json::Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(value[0]["dexToClearinghouseState"][0][0], "");
        assert_eq!(value[0]["dexToClearinghouseState"][0][1]["withdrawable"], "3.0");
        assert_eq!(value[0]["spotState"], serde_json::json!({ "balances": [] }));
        assert_eq!(value[1]["dexToClearinghouseState"], serde_json::json!([]));
        assert_eq!(value[1]["spotState"]["balances"][0]["total"], "1.25");
        assert!(value[0].get("abstraction").is_none() && value[1].get("abstraction").is_none());
        // A sub-account and an account without rows are null; there is no DEX to refuse.
        assert_eq!(reply(&ledgers, &first), Ok("null".into()));
        assert_eq!(reply(&ledgers, &USER), Ok("null".into()));
        // Moving the balance back leaves the sub-account without a DEX.
        assert_eq!(stored(&mut ledgers, OWNER, START + 20, [fund(first, false, 3_000_000)]), [APPLIED]);
        let value: serde_json::Value = serde_json::from_str(&reply(&ledgers, &OWNER).unwrap()).unwrap();
        assert_eq!(value[0]["dexToClearinghouseState"], serde_json::json!([]));
    }

    #[test]
    fn a_sub_account_has_the_fees_of_its_owner() {
        let mut ledgers = traded();
        let vip = VipRow { rates: [0.25, 0.125, 0.0, 0.0], ntl_cutoff: 100_000, staking_keep_frac_for_referrer: 0.5 };
        let mut tiers = FeeTiers::new([0.0; 2], vec![vip], vec![], vec![]);
        const DAY: u64 = 86_400_000;
        tiers.add_volume(OWNER, crate::fee_tiers::day(START), 1, 0, 10);
        let trading = ledgers.perps.trading.as_mut().unwrap();
        trading.fee_tiers = Some(tiers);
        trading.terms.fee_rates = [0.5, 0.25];
        let rates = |ledgers: &Ledgers, user: &Address| {
            let tiers = ledgers.perps.trading.as_ref().unwrap().fee_tiers.as_ref().unwrap();
            tiers.settings().get(user).map(|row| (row.rates[0], row.factor))
        };
        // The block selects the rates, and then runs the action.
        let first = sub_account(0, START + DAY + 60_000);
        let results = stored(&mut ledgers, OWNER, START + DAY + 60_000, [create("a"), create("")]);
        assert_eq!(results, [ActionResult::SubAccountCreated(first), ActionResult::Rejected(0xe8)]);
        assert_eq!((rates(&ledgers, &OWNER), rates(&ledgers, &first)), (Some((0.25, 0.5)), Some((0.25, 0.5))));
        assert_eq!(rates(&ledgers, &USER), None);
        // Its own volume would not give it any.
        stored(&mut ledgers, OWNER, START + 2 * DAY, [Step::Noop]);
        assert_eq!(rates(&ledgers, &first), Some((0.25, 0.5)));
        stored(&mut ledgers, OWNER, START + 20 * DAY + 60_000, [Step::Noop]);
        assert_eq!((rates(&ledgers, &OWNER), rates(&ledgers, &first)), (Some((0.5, 1.0)), Some((0.5, 1.0))));
    }

    const VAULTS: &str = include_str!("../../../research/work-items/RE-010-i11358-vaults/vectors.tsv");
    const LEADER: Address = [0xa9; 20];
    const FOLLOWER: Address = [0xaa; 20];
    /// A row of the vectors that gets past the checks that they cover.
    const PASSED: u16 = 0x1a2;

    fn vault_rows<const N: usize>(kind: &str) -> Vec<([&'static str; N], u16)> {
        let rows = VAULTS.lines().map(|line| line.split('\t').collect::<Vec<_>>());
        rows.filter(|row| row[0] == kind)
            .map(|row| (std::array::from_fn(|i| row[1 + i]), u16::from_str_radix(row[1 + N], 16).unwrap()))
            .collect()
    }

    fn create_vault(name: &str, initial_usd: u64, max_usdc_fee: Option<u64>) -> user_vaults::Request {
        let (name, description) = (name.into(), "description".into());
        user_vaults::Request::Create { name, description, initial_usd, nonce: 1, max_usdc_fee }
    }

    #[test]
    fn the_fields_of_vault_actions_reach_their_handlers() {
        let mut ledgers = traded();
        let vault_address = [0xc7; 20];
        let actions = [
            L1Action::CreateVault { name: "abc", description: "de", initial_usd: 5, nonce: 6, max_usdc_fee: Some(7) },
            L1Action::CreateVault { name: "abc", description: "de", initial_usd: 5, nonce: 6, max_usdc_fee: None },
            L1Action::VaultDistribute { vault_address, usd: 8 },
            L1Action::VaultModify { vault_address, allow_deposits: Some(true), always_close_on_withdraw: None },
            L1Action::VaultTransfer { vault_address, is_deposit: true, usd: 9 },
        ];
        let bodies = actions.map(|action| action.encode(ContainerMode::Map).unwrap());
        let mut signature = [1; 65];
        signature[64] = 27;
        let sign = |action| SignedAction {
            signature,
            vault_address: None,
            action,
            is_frontend: false,
            nonce: START,
            expires_after: None,
        };
        let payload = encode_payload(START, &bodies.each_ref().map(|body| sign(&body[..]))).unwrap();
        let read = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap().actions;
        let (vault, create) = (vault_address, |max_usdc_fee| user_vaults::Request::Create {
            name: "abc".into(),
            description: "de".into(),
            initial_usd: 5,
            nonce: 6,
            max_usdc_fee,
        });
        let expected = [
            create(Some(7)),
            create(None),
            user_vaults::Request::Distribute { vault, usd: 8 },
            user_vaults::Request::Modify { vault, allow_deposits: Some(true), always_close_on_withdraw: None },
            user_vaults::Request::Transfer { vault, is_deposit: true, usd: 9 },
        ];
        assert_eq!(read.len(), expected.len());
        for (action, expected) in read.iter().zip(&expected) {
            assert!(matches!(&action.step, Step::Vault(request) if request == expected), "{action:?}");
        }
        ledgers.perps.trading = None;
        let error = plan(&payload, ChainName::Testnet, &ledgers).unwrap_err();
        assert_eq!(error, "action 0: createVault is not implemented");
    }

    #[test]
    fn vaults_are_created_after_the_checks_of_node_115() {
        let rows = vault_rows::<6>("create");
        assert_eq!(rows.len(), 8);
        for (row, tag) in rows {
            let [available, initial, most]: [u64; 3] = std::array::from_fn(|i| row[i].parse().unwrap());
            let mut ledgers = traded();
            ledgers.perps.balances.insert(LEADER, available as i64);
            for (at, name) in (1..).zip(row[4].split(',').filter(|name| !name.is_empty())) {
                ledgers.vaults.insert([at; 20], OWNER, name, false);
            }
            let request = create_vault(row[3], initial, Some(most));
            if row[5] == "1" {
                let key = user_vaults::new_address(LEADER, &request);
                ledgers.vaults.insert(key, OWNER, "known", false);
            }
            let result = stored(&mut ledgers, LEADER, START, [Step::Vault(request)]).remove(0);
            if tag == PASSED {
                // Each of these deposits is less than 100 USD.
                assert_eq!(result, ActionResult::Rejected(1), "{row:?}");
            } else {
                assert_eq!(result, ActionResult::Rejected(tag), "{row:?}");
            }
        }
    }

    #[test]
    fn vault_transfers_are_checked_in_the_order_of_node_115() {
        let vault = [0xc0; 20];
        let time = |text: &str| {
            let (seconds, nanos) = text.split_once('.').unwrap();
            START + seconds.parse::<u64>().unwrap() * 1_000 + nanos.parse::<u64>().unwrap() / 1_000_000
        };
        let rows = vault_rows::<6>("transfer");
        assert_eq!(rows.len(), 14);
        for (row, tag) in rows {
            let mut ledgers = traded();
            ledgers.perps.balances.extend([(LEADER, 1_000_000_000), (vault, 100_000_000)]);
            ledgers.vaults.set_last_transfer(time(row[0]));
            if row[5] != "none" {
                ledgers.vaults.insert(vault, OWNER, "", row[5] == "closed");
            }
            if row[4] == "1" {
                ledgers.vaults.insert(LEADER, OWNER, "", false);
            }
            let (usd, is_deposit) = (row[2].parse().unwrap(), row[3] == "1");
            let request = user_vaults::Request::Transfer { vault, is_deposit, usd };
            let now = time(row[1]);
            let result = stored(&mut ledgers, LEADER, now, [Step::Vault(request)]).remove(0);
            if tag != PASSED {
                assert_eq!(result, ActionResult::Rejected(tag), "{row:?}");
            } else if is_deposit {
                // Its leader has nothing in the vault, which is less than 5%.
                assert_eq!(result, ActionResult::Rejected(2), "{row:?}");
            } else {
                // The signer has no part of the vault.
                assert_eq!(result, ActionResult::Rejected(0xb), "{row:?}");
            }
            assert_eq!(ledgers.vaults.last_transfer_is(now), tag != 0x1f, "{row:?}");
        }
    }

    #[test]
    fn the_leader_changes_the_flags_of_a_vault() {
        let vault = [0xc0; 20];
        let rows: Vec<_> = VAULTS.lines().filter_map(|line| line.strip_prefix("modify\t")).collect();
        assert_eq!(rows.len(), 9);
        for line in rows {
            let row: Vec<_> = line.split('\t').collect();
            let flag = |text: &str| (text != "2").then_some(text == "1");
            let (known, leads, tag) = (row[0] == "1", row[1] == "1", u16::from_str_radix(row[4], 16).unwrap());
            let (allow_deposits, always_close_on_withdraw) = (flag(row[2]), flag(row[3]));
            let mut ledgers = traded();
            if known {
                // Deposits allowed, and positions not closed.
                ledgers.vaults.insert(vault, if leads { OWNER } else { USER }, "", false);
            }
            let request = user_vaults::Request::Modify { vault, allow_deposits, always_close_on_withdraw };
            let result = stored(&mut ledgers, OWNER, START, [Step::Vault(request)]).remove(0);
            assert_eq!(result, if tag == PASSED { APPLIED } else { ActionResult::Rejected(tag) }, "{row:?}");
            if let Some(stored) = ledgers.vaults.get(&vault) {
                let flags = (stored.allow_deposits, stored.always_close_on_withdraw);
                assert_eq!(flags, (row[5] == "1", row[6] == "1"), "{row:?}");
            }
        }
    }

    #[test]
    fn a_vault_lives_from_its_creation_to_its_last_distribution() {
        let mut ledgers = traded();
        ledgers.perps.balances.extend([(LEADER, 11_000_000_000), (FOLLOWER, 1_000_000_000)]);
        ledgers.perps.balances.extend([([6; 20], 1), ([9; 20], 2)]);
        ledgers.perps.trading.as_mut().unwrap().terms.fee_shares = vec![([6; 20], 0.25)];
        let rejected = ActionResult::Rejected;
        let request = create_vault("My vault", 100_000_000, Some(10_000_000_000));
        let vault = user_vaults::new_address(LEADER, &request);
        let move_usd = |is_deposit, usd| Step::Vault(user_vaults::Request::Transfer { vault, is_deposit, usd });
        let distribute = |usd| Step::Vault(user_vaults::Request::Distribute { vault, usd });
        let balances = |ledgers: &Ledgers| [LEADER, FOLLOWER, vault].map(|who| ledgers.perps.balances[&who]);

        // It costs 10,000 USD, which go to the fee routes, here a quarter and the rest.
        let created = stored(&mut ledgers, LEADER, START, [Step::Vault(request)]);
        assert_eq!(created, [ActionResult::VaultCreated(vault)]);
        assert_eq!(balances(&ledgers), [900_000_000, 1_000_000_000, 100_000_000]);
        assert_eq!((ledgers.perps.balances[&[6; 20]], ledgers.perps.balances[&[9; 20]]), (2_500_000_001, 7_500_000_002));
        // Its address is that of an account.
        let again = create_vault("My vault", 100_000_000, Some(10_000_000_000));
        ledgers.perps.balances.insert(LEADER, 11_000_000_000);
        assert_eq!(stored(&mut ledgers, LEADER, START + 500, [Step::Vault(again)]), [rejected(0x1e)]);
        ledgers.perps.balances.insert(LEADER, 900_000_000);

        // Three quarters of the vault.
        assert_eq!(stored(&mut ledgers, FOLLOWER, START + 1_000, [move_usd(true, 300_000_000)]), [APPLIED]);
        assert_eq!(balances(&ledgers), [900_000_000, 700_000_000, 400_000_000]);
        assert_eq!(stored(&mut ledgers, FOLLOWER, START + 20_999, [move_usd(false, 1)]), [rejected(0xc)]);
        // The vault doubles, and half of the part of 600 USD leaves it. Half of
        // what was paid in is 150 USD, so the leader gets 10% of the other 150 USD.
        ledgers.perps.balances.insert(vault, 800_000_000);
        assert_eq!(stored(&mut ledgers, FOLLOWER, START + 21_500, [move_usd(false, 300_000_000)]), [APPLIED]);
        assert_eq!(balances(&ledgers), [915_000_000, 985_000_000, 500_000_000]);
        // A leader without a part of the vault gets the commission too: 10% of
        // what a third of the part has gained, 50 USD.
        let mut other = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        other.vaults.lead(vault, OWNER);
        let before = other.perps.balances[&OWNER];
        assert_eq!(stored(&mut other, FOLLOWER, START + 22_000, [move_usd(false, 100_000_000)]), [APPLIED]);
        assert_ne!(before, 0);
        assert_eq!(other.perps.balances[&OWNER] - before, 5_000_000);

        // 250 USD have to stay, as the leader has 40% and keeps 100 USD.
        assert_eq!(stored(&mut ledgers, FOLLOWER, START + 22_000, [distribute(100_000_000)]), [rejected(0x11)]);
        let too_much = [distribute(250_000_001), distribute(9_999_999)];
        assert_eq!(stored(&mut ledgers, LEADER, START + 22_000, too_much), [rejected(0x12), rejected(0x13)]);
        // Of 60 USD, 30 USD are profit, with 3 USD for the leader.
        assert_eq!(stored(&mut ledgers, LEADER, START + 23_000, [distribute(100_000_000)]), [APPLIED]);
        assert_eq!(balances(&ledgers), [958_000_000, 1_042_000_000, 400_000_000]);

        // 0 is everything, and closes the vault: 160 USD, 240 USD less 10% of 120 USD.
        assert_eq!(stored(&mut ledgers, LEADER, START + 24_000, [distribute(0)]), [APPLIED]);
        assert_eq!(balances(&ledgers), [1_130_000_000, 1_270_000_000, 0]);
        let results = stored(&mut ledgers, LEADER, START + 25_000, [distribute(0), move_usd(true, 5_000_000)]);
        assert_eq!(results, [rejected(8), rejected(8)]);
    }

    fn open(ledgers: &Ledgers) -> Vec<(Address, u64)> {
        let book = ledgers.books.get(&0).unwrap();
        let mut rows: Vec<_> =
            book.open_orders().iter().map(|o| (o.user, o.oid)).filter(|row| row.0 != AGENT).collect();
        rows.sort_by_key(|row| row.1);
        rows
    }

    #[test]
    fn a_scheduled_cancel_runs_once_in_the_first_period_after_its_time() {
        let mut ledgers = traded();
        let before = open(&ledgers);
        assert_eq!(before.iter().map(|row| row.0).collect::<Vec<_>>(), [OWNER, USER]);
        assert_ne!(ledgers.perps.reserved_margin(&OWNER), 0);
        let set = |time| Step::ScheduleCancel(Some(time));
        let now = START + 11_000;
        let rows = vec![
            (OWNER, now, set(now + 5_000)),
            (OWNER, now + 1, set(now + 5_001)),
            (OWNER, now + 2, set(u64::MAX)),
            (AGENT, now, set(now + 6_000)),
            (AGENT, now + 1, Step::ScheduleCancel(None)),
        ];
        let rejected = ActionResult::Rejected;
        let results = [rejected(0x11b), APPLIED, rejected(0x89), rejected(0x11d), rejected(0x11d)];
        assert_eq!(at(&mut ledgers, now, rows), results);
        // Orders 6 and 7 use one client ID, which names the newer of them.
        let cloids = [[6; 16], [6; 16], [8; 16]];
        for ((oid, user), cloid) in [(6, OWNER), (7, OWNER), (8, USER)].into_iter().zip(cloids) {
            ledgers.triggers.insert(TriggerOrder {
                oid,
                user,
                side: Side::Ask,
                limit_px: Px(9_000),
                sz: Sz(100),
                reduce_only: true,
                is_position_tpsl: false,
                trigger: TriggerCondition { is_market: true, trigger_px: Px(9_500), tpsl: Tpsl::Sl },
                timestamp: START,
                cloid: Some(cloid),
                peer_oid: None,
            });
            ledgers.books.get_mut(&0).unwrap().track_cloid(user, cloid, oid);
            *ledgers.perps.open_orders_mut().entry(user).or_default() += 1;
        }
        let named = |ledgers: &Ledgers, user, cloid| ledgers.books.get(&0).unwrap().cloid_oid(&user, cloid);
        assert_eq!(ledgers.perps.open_orders_mut()[&OWNER], 3);
        // The time has passed, but no period began.
        at(&mut ledgers, START + 19_999, vec![]);
        assert_eq!(open(&ledgers), before);
        assert_eq!(ledgers.triggers.len(), 3);
        // It comes before the actions of the block.
        let results = at(&mut ledgers, START + 20_000, vec![(OWNER, START + 20_000, order(false, 11_000, 3_000))]);
        let [ActionResult::Placed(placed)] = &results[..] else { panic!("{results:?}") };
        assert_eq!(open(&ledgers), [before[1], (OWNER, placed[0].unwrap())]);
        assert_eq!(ledgers.perps.reserved_margin(&OWNER), 3_300_000);
        // The trigger orders of the account are gone too, but not those of others.
        assert_eq!(ledgers.triggers.iter().map(|order| order.oid).collect::<Vec<_>>(), [8]);
        assert_eq!([named(&ledgers, OWNER, [6; 16]), named(&ledgers, USER, [8; 16])], [None, Some(8)]);
        // Only the order of this block counts.
        assert_eq!([OWNER, USER].map(|user| ledgers.perps.open_orders_mut()[&user]), [1, 2]);
        assert!(Ledgers::decode(ChainName::Testnet, &ledgers.encode()).is_ok());
        at(&mut ledgers, START + 30_000, vec![]);
        assert_eq!(open(&ledgers).len(), 2);
        // Removing the time keeps the order.
        let rows = vec![(OWNER, START + 30_001, set(START + 36_000)), (OWNER, START + 30_002, Step::ScheduleCancel(None))];
        assert_eq!(at(&mut ledgers, START + 30_001, rows), [APPLIED; 2]);
        at(&mut ledgers, START + 40_000, vec![]);
        assert_eq!(open(&ledgers).len(), 2);
    }

    #[test]
    fn a_scheduled_cancel_runs_ten_times_a_day() {
        let mut ledgers = traded();
        let mut now = START + 2;
        let set = |ledgers: &mut Ledgers, now| {
            at(ledgers, now, vec![(OWNER, now, Step::ScheduleCancel(Some(now + 5_001)))]).remove(0)
        };
        for _ in 0..10 {
            assert_eq!(set(&mut ledgers, now), APPLIED);
            now += 10_000;
        }
        assert_eq!(set(&mut ledgers, now), ActionResult::Rejected(0x11c));
        // `START` is the start of a day.
        let day = START + 86_400_000;
        assert_eq!(set(&mut ledgers, day - 1), ActionResult::Rejected(0x11c));
        assert_eq!(set(&mut ledgers, day), APPLIED);
        assert_eq!(ledgers.scheduled_cancels.entries[&OWNER].fired_count, 0);
    }

    fn rest(ledgers: &mut Ledgers, asset: u32, oid: u64, user: Address, (side, px): (Side, u64), sz: u64) {
        let (limit_px, sz) = (Px(px), Sz(sz));
        let (tif, cloid) = (Tif::Gtc, Some([oid as u8; 16]));
        let request = InsertOrderRequest {
            oid, user, side, limit_px, sz, tif, reduce_only: false, timestamp: START, cloid, builder: None,
        };
        let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
        ledgers.books.insert_order(asset, request, risk, sink).unwrap();
        *ledgers.perps.open_orders_mut().entry(user).or_default() += 1;
    }

    /// The spot market of `RE-010-i3919-scheduled-cancel-spot-linked`: orders
    /// 104 and 105 of `OWNER` and 107 of `USER`, after order 106 took a part of 104.
    fn with_spot_orders() -> Ledgers {
        use crate::spot_pairs::{PairBook, PairToken, SpotPair};
        use clearinghouse::spot_clearinghouse::SpotTokenSpec;
        use dex_registry::schema::Hip3Limits;
        let mut ledgers = traded();
        ledgers.spot.tokens = [("USDC", 8), ("ABC", 2)]
            .map(|(name, sz_decimals)| SpotTokenSpec { name: name.into(), sz_decimals, wei_decimals: 8 })
            .into();
        let balance = |total, hold| SpotBalance { total, hold, entry_ntl: 0 };
        ledgers.spot.user_states.insert(
            OWNER,
            [(0, balance(998_775_000_000, 735_000_000)), (1, balance(1_025_000_000_000, 40_000_000_000))].into(),
        );
        ledgers.spot.user_states.insert(
            USER,
            [(0, balance(1_001_225_000_000, 0)), (1, balance(975_000_000_000, 30_000_000_000))].into(),
        );
        let mut market = crate::spot_deployment::SpotMarketInputs::default();
        let registered = crate::sub_accounts::moment(START).unwrap();
        market.pairs.pairs.push(SpotPair { base: 1, quote: 0, registered });
        market.pairs.tokens = vec![PairToken::default(), PairToken { listed: vec![0], ..PairToken::default() }];
        market.pairs.books.push(PairBook { spot: 0, px: 50_000 });
        let limits = Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: 1.try_into().unwrap(),
            max_n_users_with_positions: 0,
        };
        let inputs = crate::perp_deploy::DeployInputs {
            limits,
            auction: None,
            require_isolated: false,
            class_4_open: false,
            other_classes_open: false,
            classes: Default::default(),
            deployment_classes: Default::default(),
            aqav2_roles: Default::default(),
            active_outcome_deployers: Default::default(),
            names_68: Default::default(),
            names_38: Default::default(),
        };
        ledgers.deployment = Some(crate::perp_deploy::Deployment::new(inputs, Some(market)));
        *ledgers.books.entry_or_default(10_000) = Book::from_open_orders(
            BookKind::Spot, Some(Px(49_000)), [], &mut NoopOverflowSink,
        ).unwrap();
        rest(&mut ledgers, 10_000, 104, OWNER, (Side::Bid, 49_000), 15_000);
        rest(&mut ledgers, 10_000, 105, OWNER, (Side::Ask, 51_000), 40_000);
        rest(&mut ledgers, 10_000, 107, USER, (Side::Ask, 52_000), 30_000);
        ledgers
    }

    /// (total, hold) of the quote token and the base token.
    fn spot_rows(ledgers: &Ledgers, user: Address) -> [(u64, u64); 2] {
        [0, 1].map(|token| ledgers.spot.user_states[&user][&token]).map(|row| (row.total, row.hold))
    }

    fn spot_oids(ledgers: &Ledgers) -> Vec<u64> {
        ledgers.books.get(&10_000).unwrap().open_orders().iter().map(|order| order.oid).collect()
    }

    /// `target.txt` of `RE-010-i3919-scheduled-cancel-spot-linked`.
    #[test]
    fn a_scheduled_cancel_takes_spot_orders_and_linked_orders() {
        let child = |book: &mut Book, parent: u64, child: u64| {
            book.find_order_mut(&OWNER, parent).unwrap().child_oids.push(child);
            book.find_order_mut(&OWNER, child).unwrap().parent_oid = Some(parent);
        };
        for links in 0..4 {
            let mut ledgers = with_spot_orders();
            let rows = [(2, false, 10_010), (3, true, 9_990)];
            let rows = rows.map(|(nonce, buy, px)| (OWNER, START + nonce, order(buy, px, 2_000)));
            let placed = at(&mut ledgers, START + 1, rows.into()).into_iter().map(|result| {
                let ActionResult::Placed(rows) = result else { panic!("{result:?}") };
                rows[0].unwrap()
            });
            let [ask, bid] = placed.collect::<Vec<_>>()[..] else { unreachable!() };
            for (asset, a, b) in [(0, ask, bid), (10_000, 104, 105)] {
                let book = ledgers.books.get_mut(&asset).unwrap();
                match links {
                    0 => {}
                    1 => child(book, a, b),
                    2 => child(book, b, a),
                    _ => link_peers(book, &OWNER, a, b),
                }
            }
            let set = Step::ScheduleCancel(Some(START + 5_002));
            assert_eq!(at(&mut ledgers, START + 1, vec![(OWNER, START + 4, set)]), [APPLIED]);
            let others = [spot_rows(&ledgers, USER), [(ledgers.perps.open_orders_mut()[&USER], 0); 2]];
            at(&mut ledgers, START + 10_000, vec![]);
            assert_eq!(open(&ledgers).iter().map(|row| row.0).collect::<Vec<_>>(), [USER], "{links}");
            assert_eq!(spot_oids(&ledgers), [107]);
            assert_eq!(spot_rows(&ledgers, OWNER), [(998_775_000_000, 0), (1_025_000_000_000, 0)]);
            assert_eq!(others, [spot_rows(&ledgers, USER), [(ledgers.perps.open_orders_mut()[&USER], 0); 2]]);
            assert_eq!((ledgers.perps.open_orders_mut()[&OWNER], ledgers.perps.reserved_margin(&OWNER)), (0, 0));
            assert_eq!(ledgers.books.get(&10_000).unwrap().cloid_oid(&OWNER, [104; 16]), None);
            assert!(Ledgers::decode(ChainName::Testnet, &ledgers.encode()).is_ok());
        }
    }

    /// `0x2c31ae0`, `RE-010-node115-exchange-spot-removal`.
    #[test]
    fn a_cancelled_spot_order_releases_what_it_holds() {
        let mut ledgers = with_spot_orders();
        let counts = ledgers.perps.open_orders_mut()[&OWNER];
        let ids = [OrderId::Numeric(107), OrderId::Numeric(99), OrderId::Client([104; 16]), OrderId::Numeric(104)];
        let step = Step::Cancel(ids.map(|id| (10_000, id)).into());
        let results = at(&mut ledgers, START + 2, vec![(OWNER, START + 2, step)]);
        let [ActionResult::Cancelled(rows)] = &results[..] else { panic!("{results:?}") };
        let missing = Err(CancelError::NotFound);
        assert_eq!(rows[..], [Err(CancelError::WrongOwner), missing, Ok(104), missing]);
        assert_eq!(spot_oids(&ledgers), [105, 107]);
        assert_eq!(spot_rows(&ledgers, OWNER), [(998_775_000_000, 0), (1_025_000_000_000, 40_000_000_000)]);
        assert_eq!(ledgers.perps.open_orders_mut()[&OWNER], counts - 1);
    }

    #[test]
    fn another_accounts_trigger_client_id_does_not_refuse_a_cancel() {
        let mut ledgers = traded();
        let cloid = [7; 16];
        // `USER` has a stored trigger order and `OWNER` a resting order, both
        // under the same client ID, which each account chooses for itself.
        ledgers.triggers.insert(TriggerOrder {
            oid: 7,
            user: USER,
            side: Side::Ask,
            limit_px: Px(9_000),
            sz: Sz(100),
            reduce_only: true,
            is_position_tpsl: false,
            trigger: TriggerCondition { is_market: true, trigger_px: Px(9_500), tpsl: Tpsl::Sl },
            timestamp: START,
            cloid: Some(cloid),
            peer_oid: None,
        });
        let resting = Order {
            asset: 0,
            is_buy: true,
            price: Quantity::from_atoms(80_000_000).unwrap(),
            size: Quantity::from_atoms(2_000_000_000).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: Some(cloid),
        };
        let placed = Step::Order(perp_ledger::batch(&[resting], Grouping::Na, None).unwrap());
        let results = at(&mut ledgers, START + 1_000, vec![(OWNER, START + 1_000, placed)]);
        let [ActionResult::Placed(rows)] = &results[..] else { panic!("{results:?}") };
        let oid = rows[0].unwrap();
        let cancel = Step::Cancel(vec![(0, OrderId::Client(cloid))]);
        let results = at(&mut ledgers, START + 2_000, vec![(OWNER, START + 2_000, cancel)]);
        assert!(matches!(&results[..], [ActionResult::Cancelled(rows)] if rows.len() == 1 && rows[0] == Ok(oid)), "{results:?}");
        assert_eq!(ledgers.triggers.len(), 1);
        // The owner's own trigger order still refuses the block.
        let cancel = Step::Cancel(vec![(0, OrderId::Client(cloid))]);
        let refused = try_at(&mut ledgers, START + 3_000, vec![(USER, START + 3_000, cancel)]);
        assert!(refused.unwrap_err().contains("trigger order"));
    }

    #[test]
    fn a_refused_scheduled_cancel_preserves_tracker_and_earlier_due_users() {
        let mut ledgers = traded();
        // `USER` ([1; 20]) comes before `OWNER` ([2; 20]) in BTreeMap address order.
        let rows = vec![
            (USER, START + 10, order(true, 8_000, 2_000)),
            (USER, START + 11, Step::ScheduleCancel(Some(START + 5_020))),
            (OWNER, START + 12, Step::ScheduleCancel(Some(START + 5_020))),
        ];
        let applied = at(&mut ledgers, START + 10, rows);
        let [ActionResult::Placed(placed), APPLIED, APPLIED] = &applied[..] else {
            panic!("{applied:?}");
        };
        let user_oid = placed[0].unwrap();
        // Give `OWNER` an unconfigured spot resting order so `expire` must refuse.
        let request = InsertOrderRequest {
            oid: 90,
            user: OWNER,
            side: Side::Bid,
            limit_px: Px(8_000),
            sz: Sz(2_000),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: START,
            cloid: None,
            builder: None,
        };
        let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
        ledgers.books.insert_order(10_000, request, risk, sink).unwrap();

        let before_tracker = ledgers.scheduled_cancels.clone();
        let before_user_count = ledgers.books.get(&0).unwrap().open_order_count(&USER);
        assert!(before_user_count > 0);
        let err = try_at(&mut ledgers, START + 10_000, vec![]).unwrap_err();
        assert!(err.contains("spot orders"), "{err}");

        // Neither `USER`'s perp order nor any `scheduled_cancels` entry may be mutated.
        assert_eq!(ledgers.scheduled_cancels, before_tracker);
        assert_eq!(ledgers.books.get(&0).unwrap().open_order_count(&USER), before_user_count);
        assert!(ledgers.books.get(&0).unwrap().get_order(user_oid).is_some());
    }

    #[test]
    fn a_scheduled_cancel_cancels_spot_orders_and_releases_holds() {
        use clearinghouse::spot_clearinghouse::SpotBalance;
        use dex_registry::schema::Hip3Limits;
        use node115_orderbook::BookKind;

        let mut ledgers = traded();
        let (mut spot, market, _, _) = crate::spot_deployment::sample(OWNER);
        // Pair 0 is (base = token 1 "AQ", quote = token 0 "USDC"), both sz_decimals=2, wei_decimals=8.
        let deploy_inputs = crate::perp_deploy::DeployInputs {
            limits: Hip3Limits {
                total_oi_cap2: 11,
                oi_sz_cap_per_perp: 12,
                max_transfer_ntl2: 13,
                max_under_initial_margin_transfer_ntl2: 14,
                daily_px_range: 15.try_into().unwrap(),
                max_n_users_with_positions: 16,
            },
            auction: None,
            require_isolated: false,
            class_4_open: false,
            other_classes_open: false,
            classes: Default::default(),
            deployment_classes: Default::default(),
            aqav2_roles: Default::default(),
            active_outcome_deployers: Default::default(),
            names_68: Default::default(),
            names_38: Default::default(),
        };
        ledgers.deployment = Some(crate::perp_deploy::Deployment::new(deploy_inputs, Some(market)));
        // Bid: px=500, sz=200 => raw quote hold = 500 * 200 = 100_000 (token 0).
        // Ask: px=600, sz=300 => raw base hold = 300 * 10^(8-2) = 300_000_000 (token 1).
        let owner_balances = spot.user_states.entry(OWNER).or_default();
        owner_balances.insert(0, SpotBalance { total: 500_000, hold: 100_000, entry_ntl: 0 });
        owner_balances.insert(1, SpotBalance { total: 1_000_000_000, hold: 300_000_000, entry_ntl: 0 });
        let user_balances = spot.user_states.entry(USER).or_default();
        user_balances.insert(0, SpotBalance { total: 500_000, hold: 50_000, entry_ntl: 0 });
        ledgers.spot = spot;

        let cloid = [0x42; 16];
        let mut spot_book = node115_orderbook::Book::from_open_orders(
            BookKind::Spot,
            Some(Px(500)),
            [],
            &mut NoopOverflowSink,
        )
        .unwrap();
        let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
        for (oid, user, side, px, sz, cid) in [
            (70, OWNER, Side::Bid, 500, 200, Some(cloid)),
            (71, OWNER, Side::Ask, 600, 300, None),
            (72, USER, Side::Bid, 500, 100, None),
        ] {
            spot_book
                .insert_order(
                    InsertOrderRequest {
                        oid,
                        user,
                        side,
                        limit_px: Px(px),
                        sz: Sz(sz),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: START,
                        cloid: cid,
                        builder: None,
                    },
                    risk,
                    sink,
                )
                .unwrap();
        }
        *ledgers.books.entry_or_default(10_000) = spot_book;
        *ledgers.perps.open_orders_mut().entry(OWNER).or_default() += 2;
        *ledgers.perps.open_orders_mut().entry(USER).or_default() += 1;

        // Round-trip Ledgers encoding to confirm Deployment.spot_market survives checkpointing.
        let encoded = ledgers.encode();
        ledgers = Ledgers::decode(ChainName::Local, &encoded).unwrap();

        let set = Step::ScheduleCancel(Some(START + 5_020));
        assert_eq!(at(&mut ledgers, START + 10, vec![(OWNER, START + 10, set)]), [APPLIED]);
        assert_eq!(at(&mut ledgers, START + 10_000, vec![]), []);

        let book = ledgers.books.get(&10_000).unwrap();
        assert_eq!(book.open_order_count(&OWNER), 0);
        assert!(book.get_order(70).is_none());
        assert!(book.get_order(71).is_none());
        assert!(book.get_order_by_cloid(&OWNER, cloid).is_none());
        // Other user's spot order and hold remain untouched.
        assert_eq!(book.open_order_count(&USER), 1);
        assert!(book.get_order(72).is_some());

        let owner_spot = &ledgers.spot.user_states[&OWNER];
        assert_eq!(owner_spot[&0].hold, 0);
        assert_eq!(owner_spot[&0].total, 500_000);
        assert_eq!(owner_spot[&1].hold, 0);
        assert_eq!(owner_spot[&1].total, 1_000_000_000);
        assert_eq!(ledgers.spot.user_states[&USER][&0].hold, 50_000);
        assert_eq!(ledgers.perps.open_orders_mut().get(&OWNER).copied().unwrap_or(0), 0);
        assert_eq!(ledgers.scheduled_cancels.entries[&OWNER].fired_count, 1);
        assert_eq!(ledgers.scheduled_cancels.entries[&OWNER].deadline, None);
    }

    /// Write `kind` ("peer" or "child") links between orders of `OWNER`.
    fn link(book: &mut Book, kind: &str, orders: &[u64]) {
        link_orders(book, &OWNER, kind, orders);
    }

    fn link_orders(book: &mut Book, owner: &Address, kind: &str, orders: &[u64]) {
        match kind {
            "peer" => link_peers(book, owner, orders[0], orders[1]),
            _ => {
                for &child in &orders[1..] {
                    book.find_order_mut(owner, orders[0]).unwrap().child_oids.push(child);
                    book.find_order_mut(owner, child).unwrap().parent_oid = Some(orders[0]);
                }
            }
        }
    }

    /// Six orders: a to e of `OWNER`, f of `USER`. The spot orders are those
    /// of `RE-010-i3919-linked-cancel`.
    fn six_orders(asset: u32) -> (Ledgers, [u64; 6]) {
        if asset == 0 {
            let mut ledgers = traded();
            let rows = [(true, 8_000), (true, 7_990), (false, 12_000), (false, 12_010), (true, 7_980), (true, 7_970)];
            let rows = rows.iter().enumerate().map(|(i, &(buy, px))| {
                let user = if i < 5 { OWNER } else { USER };
                (user, START + 2 + i as u64, order_with(buy, px, 2_000 + i as u64, Some([200 + i as u8; 16])))
            });
            let placed = at(&mut ledgers, START + 1, rows.collect()).into_iter().map(|result| {
                let ActionResult::Placed(rows) = result else { panic!("{result:?}") };
                rows[0].unwrap()
            });
            let ids = placed.collect::<Vec<_>>().try_into().unwrap();
            return (ledgers, ids);
        }
        let mut ledgers = with_spot_orders();
        let (bid, ask) = (Side::Bid, Side::Ask);
        let rows = [
            (OWNER, (bid, 49_000), 30_000),
            (OWNER, (bid, 48_990), 40_000),
            (OWNER, (ask, 51_000), 50_000),
            (OWNER, (ask, 51_010), 60_000),
            (OWNER, (bid, 48_980), 70_000),
            (USER, (bid, 48_970), 30_000),
        ];
        let ids = [200, 201, 202, 203, 204, 205];
        for (oid, (user, at, sz)) in ids.into_iter().zip(rows) {
            rest(&mut ledgers, asset, oid, user, at, sz);
            let (token, hold) = if at.0 == bid { (0, at.1 * sz) } else { (1, sz * 1_000_000) };
            ledgers.spot.user_states.get_mut(&user).unwrap().get_mut(&token).unwrap().hold += hold;
        }
        (ledgers, ids)
    }

    /// `target.txt` of `RE-010-i3919-linked-cancel`.
    #[test]
    fn a_cancel_follows_the_links_as_115_does() {
        let text = include_str!("../../../research/work-items/RE-010-i3919-linked-cancel/target.txt");
        let mut cancels = 0;
        for (case, by_cloid) in text[2..].split("\n> ").flat_map(|case| [(case, false), (case, true)]) {
            let mut lines = case.lines();
            let (title, links) = lines.next().unwrap().split_once(": ").unwrap();
            let asset = if title.starts_with("perp") { 0 } else { 10_000 };
            let (mut ledgers, ids) = six_orders(asset);
            let id = |name: char| ids[name as usize - 'a' as usize];
            for link_text in links.split(", ") {
                let (kind, orders) = link_text.split_once(' ').unwrap();
                let orders: Vec<_> = orders.split(' ').map(|name| id(name.chars().next().unwrap())).collect();
                link(ledgers.books.get_mut(&asset).unwrap(), kind, &orders);
            }
            // The accounts have other orders here, before the six of the case.
            let old = |ledgers: &mut Ledgers| {
                let counts = [OWNER, USER].map(|user| ledgers.perps.open_orders_mut()[&user]);
                (counts, if asset == 0 { [0; 2] } else { spot_rows(ledgers, OWNER).map(|row| row.1) })
            };
            let (counts, holds) = old(&mut ledgers);
            let first: [u64; 2] = if asset == 0 { [0; 2] } else { [6_858_200_000, 110_000_000_000] };
            let state = |ledgers: &mut Ledgers| {
                let (now, held) = old(ledgers);
                let book = ledgers.books.get(&asset).unwrap();
                let letter = |oid: &u64| (b'a' + ids.iter().position(|id| id == oid).unwrap() as u8) as char;
                let mut out = String::new();
                for order in ids.iter().filter_map(|&oid| book.get_order(oid)) {
                    let option = |oid: &Option<u64>| oid.as_ref().map_or('-', letter);
                    let children: String = order.child_oids.iter().map(letter).collect();
                    let children = if children.is_empty() { "-" } else { &children };
                    let (name, parent, peer) = (letter(&order.oid), option(&order.parent_oid), option(&order.peer_oid));
                    out += &format!("{name}:{parent}{peer}{children} ");
                }
                out += &format!("| open {} {}", now[0] + 5 - counts[0], now[1] + 1 - counts[1]);
                if asset != 0 {
                    out += &format!(" | hold {} {}", held[0] + first[0] - holds[0], held[1] + first[1] - holds[1]);
                }
                out
            };
            assert_eq!(state(&mut ledgers), lines.next().unwrap(), "{title}");
            for (step, line) in lines.enumerate() {
                let (cancel, after) = line.split_once(" => ").unwrap();
                let mut words = cancel.split(' ').skip(1);
                let mut who = words.next().unwrap().chars();
                let user = if who.next() == Some('A') { OWNER } else { USER };
                let name = who.next().unwrap();
                let (oid, cloid) = (id(name), [200 + (name as u8 - b'a'); 16]);
                let named = if by_cloid { OrderId::Client(cloid) } else { OrderId::Numeric(oid) };
                let now = START + 20 + step as u64;
                let results = at(&mut ledgers, now, vec![(user, now, Step::Cancel(vec![(asset, named)]))]);
                let [ActionResult::Cancelled(rows)] = &results[..] else { panic!("{results:?}") };
                assert_eq!(rows[0].ok(), (words.next() == Some("0x1a2")).then_some(oid), "{title}: {cancel}");
                assert_eq!(state(&mut ledgers), after, "{title}: {cancel}");
                assert!(Ledgers::decode(ChainName::Testnet, &ledgers.encode()).is_ok());
                cancels += 1;
            }
        }
        assert_eq!(cancels, 34 * 2);
    }

    #[test]
    fn links_that_a_cancel_cannot_follow_refuse_the_block_before_any_row_runs() {
        let trigger = |oid| TriggerOrder {
            oid,
            user: OWNER,
            side: Side::Ask,
            limit_px: Px(9_000),
            sz: Sz(1),
            reduce_only: true,
            is_position_tpsl: false,
            trigger: TriggerCondition { trigger_px: Px(9_000), is_market: true, tpsl: Tpsl::Sl },
            timestamp: START,
            cloid: None,
            peer_oid: None,
        };
        for case in 0..5 {
            let asset = if case == 3 { 10_000 } else { 0 };
            let (mut ledgers, [a, b, c, normal, ..]) = six_orders(asset);
            let book = ledgers.books.get_mut(&asset).unwrap();
            match case {
                // A stored trigger order as the peer, or below a child.
                0 => book.find_order_mut(&OWNER, a).unwrap().peer_oid = Some(900),
                1 => {
                    link(book, "child", &[a, b]);
                    book.find_order_mut(&OWNER, b).unwrap().child_oids.push(900);
                }
                // A loop.
                2 => {
                    link(book, "child", &[a, b]);
                    link(book, "child", &[b, c]);
                    link(book, "child", &[c, a]);
                }
                // A book without its spot pair.
                3 => {
                    link(book, "peer", &[a, b]);
                    ledgers.deployment = None;
                }
                // The stored order of another account is no link.
                _ => book.find_order_mut(&OWNER, a).unwrap().child_oids.push(900),
            }
            ledgers.triggers.insert(TriggerOrder { user: if case == 4 { USER } else { OWNER }, ..trigger(900) });
            let rows = |ledgers: &Ledgers| -> Vec<node115_orderbook::OrderRecord> {
                ledgers.books.get(&asset).unwrap().open_orders().into_iter().cloned().collect()
            };
            let before = rows(&ledgers);
            let cancel = |ids: &[u64]| Step::Cancel(ids.iter().map(|&id| (asset, OrderId::Numeric(id))).collect());
            let result = try_at(&mut ledgers, START + 20, vec![(OWNER, START + 20, cancel(&[normal, a]))]);
            if case == 4 {
                assert_eq!(result.unwrap(), [ActionResult::Cancelled(vec![Ok(normal), Ok(a)])]);
                assert_eq!(ledgers.triggers.len(), 1);
                continue;
            }
            assert!(result.unwrap_err().contains("these links"), "{case}");
            assert_eq!(rows(&ledgers), before);
            // Neither the wrong account nor a list that is too long follows links.
            let results = at(
                &mut ledgers,
                START + 21,
                vec![(USER, START + 21, cancel(&[a])), (OWNER, START + 21, cancel(&[a; MAX_CANCELS + 1]))],
            );
            let wrong = ActionResult::Cancelled(vec![Err(CancelError::WrongOwner)]);
            assert_eq!(results, [wrong, ActionResult::Rejected(TAG_TOO_LONG)]);
        }
    }

    /// Samples run every second and payments every 20 here, but both wait for
    /// the first block of a 10 second period.
    #[test]
    fn funding_is_paid_from_the_samples_of_the_books() {
        let mut ledgers = traded();
        // Oracle 0.952, with 0.9 bid and 1 asked for 10 USD.
        ledgers.perps.markets[0].oracle_px = 9_520;
        let trading = ledgers.perps.trading.as_mut().unwrap();
        trading.funding_guard = BucketGuard { bucket_millis: 20_000, last_bucket: START / 20_000 };
        let guard = BucketGuard { bucket_millis: 1_000, last_bucket: START / 1_000 };
        trading.funding = Some(Funding::new(guard, 10_000_000, false, 0.0005));
        let samples = |ledgers: &Ledgers| {
            ledgers.perps.trading.as_ref().unwrap().funding.as_ref().unwrap().samples(0).to_vec()
        };
        let rows = vec![
            (USER, START + 2, order(true, 10_000, 1_004)),
            // Takes the only bid away in the block at 20 seconds, after the sample.
            (USER, START + 3, Step::ScheduleCancel(Some(START + 15_000))),
        ];
        assert!(matches!(at(&mut ledgers, START + 9_999, rows)[..], [ActionResult::Placed(_), APPLIED]));
        assert_eq!(samples(&ledgers).len(), 0);
        let first = -0.0021008403361344463;
        at(&mut ledgers, START + 10_000, vec![]);
        at(&mut ledgers, START + 19_999, vec![]);
        assert_eq!(samples(&ledgers), [first]);

        // The rate is -0.0016008 / 8, and the value is that of the new price.
        // All amounts are cut to whole units, and `USER` with the largest
        // position takes the one that is missing.
        ledgers.perps.markets[0].oracle_px = 9_400;
        let balances = |ledgers: &Ledgers| [USER, OWNER, AGENT].map(|user| ledgers.perps.balances[&user]);
        let mut before = balances(&ledgers);
        let mut changes = |ledgers: &Ledgers| {
            let now = balances(ledgers);
            let was = std::mem::replace(&mut before, now);
            [0, 1, 2].map(|i| now[i] - was[i])
        };
        at(&mut ledgers, START + 20_000, vec![]);
        assert_eq!(changes(&ledgers), [188_100_627, -188_098_739, -1_888]);
        let second = 0.010638297872340496;
        assert_eq!(samples(&ledgers), [second]);
        let held = ledgers.perps.trading.as_ref().unwrap().position(&AGENT, 0).unwrap();
        assert_eq!((held.size, held.funding), (-1_004, [1_888; 3]));

        // Without a bid there is no sample, and then no payment.
        at(&mut ledgers, START + 30_000, vec![]);
        assert_eq!(samples(&ledgers), [second]);
        at(&mut ledgers, START + 40_000, vec![]);
        assert_eq!(changes(&ledgers), [-1_191_261_960, 1_191_250_000, 11_960]);
        assert_eq!(samples(&ledgers).len(), 0);
        at(&mut ledgers, START + 60_000, vec![]);
        assert_eq!(changes(&ledgers), [0; 3]);
    }

    /// `RE-011-i3917-bridge-force-epoch`: the block clock is the packed date of
    /// #115 with its calendar flags (chrono `YearFlags`: common year bit 8,
    /// plus the weekday that ends the year before), as `node115_date_from_ce_days`
    /// gives them; a zero flag nibble is no date.
    #[test]
    fn the_block_clock_packs_the_calendar_flags() {
        let date = |ms| clock(ms).unwrap().date;
        // 2025-01-01, a common year after a Tuesday (E: 8 | 1).
        assert_eq!(date(START), 2025 << 13 | 1 << 4 | 0o11);
        // 2024-12-31, ordinal 366 of a leap year after a Sunday (GF: 0 | 6).
        assert_eq!(date(START - 1), 2024 << 13 | 366 << 4 | 0o06);
        // 2026-03-01, ordinal 60 of a common year after a Wednesday (D: 8 | 2).
        assert_eq!(date(1_772_323_200_000), 2026 << 13 | 60 << 4 | 0o12);
    }

    /// `RE-011-i3917-bridge-begin-block-round`: a block that publishes a
    /// validator snapshot opens the bridge round of the newest epoch
    /// (`0x2bdf8f0` -> `0x36c8780` -> `0x3688f90`); an open round is kept.
    #[test]
    fn a_published_snapshot_opens_the_bridge_round_of_its_epoch() {
        let mut ledgers = with_owner();
        ledgers.l1_validators = L1Validators::sample();
        let rounds = |ledgers: &Ledgers| ledgers.bridge.validator_set_signatures.clone();
        assert!(rounds(&ledgers).is_empty());
        // START is 80 s into a 190-second bucket of the sample store.
        assert_eq!(at(&mut ledgers, START, vec![]), []);
        assert_eq!(rounds(&ledgers), [(191, bridge::SignatureRound::default())].into());
        let signed = bridge::SignatureRound { decided: true, signatures: [([9; 32], [8; 65])].into() };
        ledgers.bridge.validator_set_signatures.insert(192, signed.clone());
        at(&mut ledgers, START + 109_000, vec![]);
        assert_eq!(ledgers.l1_validators.store.as_ref().unwrap().next_epoch, 192);
        assert_eq!(rounds(&ledgers).len(), 2);
        // Epoch 192 is published, its round is open already (`0x9e`): the
        // error is dropped and the round keeps its signatures.
        assert_eq!(at(&mut ledgers, START + 110_000, vec![]), []);
        assert_eq!(ledgers.l1_validators.store.as_ref().unwrap().next_epoch, 193);
        assert_eq!(rounds(&ledgers), [(191, bridge::SignatureRound::default()), (192, signed)].into());
    }

    /// Three validators with 40, 30 and 30 of 100 in the selected epoch 1.
    fn three_validators() -> L1Validators {
        let member = |(n, stake): (u8, u64)| {
            let other = l1_validators::Profile { cold: [n; 20], stakes: [([0xd0; 20], stake)].into() };
            ([n; 32], node115_staking::snapshot_publication::Member { signer: [n; 20], other })
        };
        let mut validators = L1Validators::sample();
        let store = validators.store.as_mut().unwrap();
        let mut snapshot = store.history[&182].clone();
        snapshot.members = [(1, 40), (2, 30), (3, 30)].map(member).into();
        store.history = [(1, snapshot)].into();
        store.selected_epoch = 1;
        validators
    }

    /// `RE-011-i3917-bridge-settle-in-begin-block`: `0x54c0390` to the return of `0x5aff7c0`, on
    /// the state that the vote handlers of #115 left. The row is that of member 34.
    #[test]
    fn a_begin_block_settles_deposits_as_115_does() {
        use bridge::{DepositElectorate, DepositVotePayload, DepositVoter, EthEventId, Node115BridgeEvent};
        use bridge::{ValidatorSetSnapshot, ValidatorStake};
        const ORACLE: &str =
            include_str!("../../../research/work-items/RE-011-i3917-bridge-settle-in-begin-block/oracle.tsv");
        /// 2025-12-19T23:59:59.750Z, when the deposit finishes.
        const FINISHED: u64 = 1_766_188_799_750;
        let member = |n: u8| [n; 20];
        let (mut rows, mut lowered) = (0, 0);
        for line in ORACLE.lines().skip(1) {
            let cells: Vec<_> = line.split('\t').collect();
            let [role, delay, after, weight, queued, votes, counted, left] = cells[..] else { panic!("{line}") };
            let mut ledgers = with_owner();
            ledgers.begin_block.bucket_millis = 1;
            ledgers.l1_validators.members = [33, 34, 35].map(member).into();
            ledgers.bridge.dvpd = delay.parse().unwrap();
            let charged = weight.parse().ok();
            if let Some(weight) = charged {
                let last_charge = None;
                ledgers.replay.usage.insert(member(34), ExpiryUsage { weight, last_charge });
            }
            let stake = |n| ValidatorStake { key: [n; 32], hot_address: [n; 20], cold_address: [n; 20], power: 100 };
            let set = ValidatorSetSnapshot { epoch: 7, validators: [1, 2, 3].map(stake).into() };
            let (by, of) = (|n: u8| DepositVoter::Validator([n; 20]), |n| DepositVoter::Member(member(n)));
            let voters = match role {
                "voted" | "left" => vec![of(34), of(33), by(1), by(2), by(3)],
                "missed" => vec![of(35), of(33), by(1), by(2), by(3)],
                "open" => vec![of(34), by(1)],
                other => panic!("{other}"),
            };
            let id = EthEventId {
                block_number: 100,
                t: 5,
                event_type: Node115BridgeEvent::Deposit,
                log_index: 0,
                tx_hash: [0x44; 32],
            };
            let time = clock(FINISHED).unwrap();
            let time = BridgeTime::new(time.date, time.seconds, time.nanos);
            for voter in voters {
                let electorate = DepositElectorate { validators: &set, members: &ledgers.l1_validators.members };
                let paid = DepositVotePayload { user: USER, usd: 6_000_000 };
                ledgers.bridge.vote_eth_deposit(voter, &id, &paid, time, electorate).unwrap();
            }
            if role == "left" {
                ledgers.l1_validators.members.remove(&member(34));
            }
            assert_eq!(at(&mut ledgers, FINISHED + after.parse::<u64>().unwrap(), vec![]), []);
            let state = &ledgers.bridge;
            assert_eq!(state.dvp.len().to_string(), queued, "{line}");
            assert_eq!(state.eth_id_to_deposit_votes.entries.len().to_string(), votes, "{line}");
            assert_eq!(state.dvs.iter().count().to_string(), counted, "{line}");
            let row = ledgers.replay.usage.get(&member(34)).map(|row| row.weight);
            assert_eq!(row.map_or("-".into(), |weight| weight.to_string()), left, "{line}");
            rows += 1;
            lowered += u32::from(row != charged);
        }
        assert_eq!((rows, lowered), (160, 36));
    }

    /// `RE-011-i3917-bridge-switch-votes` and the gate of `RE-011-node115-withdraw3`: the votes of
    /// two thirds of the stake and an address of the list stop and allow `withdraw3`.
    #[test]
    fn global_votes_stop_withdrawals() {
        let listed = exchange::global_vote::listed_addresses(ChainName::Testnet as u8)[0];
        let mut ledgers = with_owner();
        ledgers.l1_validators = three_validators();
        ledgers.perps.balances = [(USER, 100_000_000)].into();
        ledgers.bridge.bal = 100_000_000;
        for user in [listed, [1; 20], [2; 20]] {
            ledgers.spot.user_states.entry(user).or_default();
        }
        let mut now = START;
        let mut round = |ledgers: &mut Ledgers, choice: Choice, last: ActionResult| {
            now += 1_000;
            let votes = [[1; 20], listed, [2; 20]].map(|voter| (voter, now, Step::VoteGlobal(choice.clone())));
            assert_eq!(at(ledgers, now, votes.into()), [APPLIED, APPLIED, last], "{choice:?}");
            now += 1_000;
            let destination = crate::engine::format_hex_20(&OWNER);
            let request = withdraw3::Request { destination, amount: "2".into(), time: now };
            at(ledgers, now, vec![(USER, now, Step::Withdraw3 { fee: 0, request })]).remove(0)
        };
        let stopped = ActionResult::Rejected(0x28);
        use bridge::state_rmp::StateR;
        use Choice::{DepositWait, IgnoreStop, StopWithdrawals};
        assert_eq!(round(&mut ledgers, StopWithdrawals(true), APPLIED), stopped);
        assert_eq!(ledgers.bridge.pending_withdrawals.len(), 0);
        assert_eq!(ledgers.perps.balances[&USER], 100_000_000);
        // The exception is kept over a restart, and lifting the stop ends it.
        assert_eq!(round(&mut ledgers, IgnoreStop(true), APPLIED), APPLIED);
        let mut ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert!(ledgers.freeze.withdrawals_stopped && ledgers.bridge.oaw);
        assert_eq!(round(&mut ledgers, StopWithdrawals(false), APPLIED), APPLIED);
        assert!(!ledgers.freeze.withdrawals_stopped && !ledgers.bridge.oaw);
        assert_eq!(round(&mut ledgers, StopWithdrawals(true), APPLIED), stopped);
        assert_eq!(round(&mut ledgers, StopWithdrawals(false), APPLIED), APPLIED);
        assert_eq!(round(&mut ledgers, DepositWait("1.5".into()), APPLIED), APPLIED);
        assert_eq!(ledgers.bridge.dvpd, 1.5);
        // The vote that decides gets the refusal of the value.
        assert_eq!(round(&mut ledgers, DepositWait("-1".into()), ActionResult::Rejected(0x154)), APPLIED);
        assert_eq!(ledgers.bridge.dvpd, 1.5);
        assert_eq!(ledgers.bridge.pending_withdrawals.len(), 5);

        // `RE-011-i3917-bridge-reserve-vote`: of the 90 USD left, `i` stays in the bridge.
        let mut reserve = |i, a, last| round(&mut ledgers, Choice::Reserve(StateR::C { i, a }), last);
        assert_eq!(reserve(88_000_001, 88_000_001, APPLIED), stopped);
        assert_eq!(reserve(88_000_000, u64::MAX, ActionResult::Rejected(0x154)), stopped);
        assert_eq!(reserve(88_000_000, 87_999_999, ActionResult::Rejected(0x155)), stopped);
        assert_eq!(reserve(88_000_000, 90_000_000, APPLIED), APPLIED);
        assert_eq!(reserve(88_000_000, 90_000_000, APPLIED), stopped);
        let mut ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert_eq!(ledgers.bridge.r, StateR::C { i: 88_000_000, a: 90_000_000 });
        assert_eq!(round(&mut ledgers, Choice::Reserve(StateR::B), APPLIED), APPLIED);

        // Stake alone does not decide, nor does the list alone.
        now += 1_000;
        let vote = |voter| (voter, now, Step::VoteGlobal(StopWithdrawals(true)));
        assert_eq!(at(&mut ledgers, now, vec![vote([1; 20]), vote([2; 20])]), [APPLIED, APPLIED]);
        assert!(!ledgers.freeze.withdrawals_stopped);
        assert_eq!(at(&mut ledgers, now + 1, vec![vote([4; 20])]), [ActionResult::Rejected(0x95)]);
    }

    fn abstraction_step(user: Option<Address>, mode: u8, flag: bool) -> Step {
        Step::Abstraction { user, mode, flag }
    }

    #[test]
    fn the_abstraction_actions_reach_the_class_setter() {
        use action_wire::eip712::AbstractionKind;
        use action_wire::user::{DataMode, UserSignedAction};
        let ledgers = traded();
        let account = [0xc7; 20];
        let mut id = [0; 32];
        id[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let user = |action| {
            UserSignedAction { signature_chain_id_le: id, chain: ChainSelector::Testnet, action }
                .encode(ContainerMode::Map, DataMode::Binary)
                .unwrap()
        };
        let l1 = |action: L1Action<'_>| action.encode(ContainerMode::Map).unwrap();
        let bodies = [
            user(UserAction::UserDexAbstraction { user: account, enabled: true, nonce: START }),
            user(UserAction::UserDexAbstraction { user: account, enabled: false, nonce: START }),
            user(UserAction::UserPortfolioMargin { user: account, enabled: true, nonce: START }),
            user(UserAction::UserPortfolioMargin { user: account, enabled: false, nonce: START }),
            user(UserAction::UserSetAbstraction { user: account, abstraction: AbstractionKind::UnifiedAccount, nonce: START }),
            l1(L1Action::AgentEnableDexAbstraction {}),
            l1(L1Action::AgentSetAbstraction { abstraction: AbstractionKind::PortfolioMargin }),
        ];
        let mut signature = [1; 65];
        signature[64] = 27;
        let sign = |action| SignedAction {
            signature,
            vault_address: None,
            action,
            is_frontend: false,
            nonce: START,
            expires_after: None,
        };
        let payload = encode_payload(START, &bodies.each_ref().map(|body| sign(&body[..]))).unwrap();
        let read = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap().actions;
        let some = Some(account);
        let expected = [(some, 2, true), (some, 1, true), (some, 4, true), (some, 1, true), (some, 3, true), (None, 2, false), (None, 4, false)];
        assert_eq!(read.len(), expected.len());
        for (action, &(user, mode, flag)) in read.iter().zip(&expected) {
            assert!(
                matches!(action.step, Step::Abstraction { user: u, mode: m, flag: f } if (u, m, f) == (user, mode, flag)),
                "{action:?}"
            );
        }
    }

    #[test]
    fn abstraction_actions_end_where_node_115_changes_nothing() {
        let mut ledgers = traded();
        let rejected = ActionResult::Rejected;
        let first = sub_account(0, START);
        stored(&mut ledgers, OWNER, START, [create("a")]);
        let before = ledgers.encode();
        // Flag 1: the class is 0, so only "default" is accepted, and "dexAbstraction" is refused.
        // Another account must be a sub-account of the caller (0xeb).
        let steps = [
            abstraction_step(Some(OWNER), 0, true),
            abstraction_step(Some(first), 0, true),
            abstraction_step(Some(USER), 0, true),
            abstraction_step(Some(USER), 2, true),
        ];
        assert_eq!(stored(&mut ledgers, OWNER, START + 10, steps), [APPLIED, APPLIED, rejected(0xeb), rejected(0xeb)]);
        // Flag 0 refuses every mode but 3 from class 0. Modes below 2 do not need the deployers.
        let steps = [abstraction_step(None, 0, false), abstraction_step(None, 1, false)];
        assert_eq!(stored(&mut ledgers, OWNER, START + 20, steps), [rejected(0x181), rejected(0x181)]);
        // The replay counters move; nothing else does.
        let mut after = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        after.replay = Ledgers::decode(ChainName::Testnet, &before).unwrap().replay;
        assert_eq!(after.encode(), before);
    }

    #[test]
    fn abstraction_transitions_and_unknown_deployers_refuse_the_block() {
        let mut ledgers = traded();
        let error = try_at(&mut ledgers, START, vec![(OWNER, START + 10, abstraction_step(None, 1, true))]);
        assert_eq!(error.unwrap_err(), "action 0: an abstraction transition is not implemented");
        // From mode 2 on the setter reads the deployers, which need the deployment state.
        assert!(ledgers.deployment.is_none());
        let modes = [(2, true), (3, true), (4, true), (2, false), (3, false), (4, false)];
        for (nonce, (mode, flag)) in (START + 20..).zip(modes) {
            let error = try_at(&mut ledgers, START, vec![(OWNER, nonce, abstraction_step(None, mode, flag))]);
            assert_eq!(error.unwrap_err(), "action 0: the deployers of the account are not known", "{mode} {flag}");
        }
    }

    #[test]
    fn abstraction_actions_read_the_token_deployers() {
        let mut ledgers = with_spot_orders();
        let rejected = ActionResult::Rejected;
        // No token has a deployer: mode 2 is refused, modes 3 and 4 would change the class.
        let steps = [abstraction_step(None, 2, true), abstraction_step(None, 2, false), abstraction_step(None, 4, false)];
        assert_eq!(stored(&mut ledgers, OWNER, START + 10, steps), [rejected(0x181), rejected(0x181), rejected(0x181)]);
        for (nonce, (mode, flag)) in (START + 30..).zip([(3, true), (4, true), (3, false)]) {
            let error = try_at(&mut ledgers, START + 30, vec![(OWNER, nonce, abstraction_step(None, mode, flag))]);
            assert_eq!(error.unwrap_err(), "action 0: an abstraction transition is not implemented", "{mode} {flag}");
        }
        // Which tokens 0x2c767d0 lists is not known, so a deployer refuses the block from mode 2 on.
        let market = ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
        market.pairs.tokens[1].deployer = Some(OWNER);
        let error = try_at(&mut ledgers, START + 40, vec![(OWNER, START + 40, abstraction_step(None, 2, true))]);
        assert_eq!(error.unwrap_err(), "action 0: an abstraction action of a deployer is not implemented");
        assert_eq!(stored(&mut ledgers, OWNER, START + 50, [abstraction_step(None, 0, true)]), [APPLIED]);
        // A class given by the deployment inputs is read.
        ledgers.deployment.as_mut().unwrap().inputs.classes.insert(USER, 2);
        let steps = [abstraction_step(None, 0, true), abstraction_step(None, 1, false)];
        assert_eq!(stored(&mut ledgers, USER, START + 60, steps), [rejected(0x181), rejected(0x181)]);
    }
}
