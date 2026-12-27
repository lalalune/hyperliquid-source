//! Native `#115` `0x2c71250` HyperEVM -> L1 effects application (`exchange::end_block`).
//!
//! Grounds the end-to-end HyperEVM block builder + L1 ledger effect loop on
//! Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//!
//! 1. **EVM execution & log scanning (`0x2c71eb0 -> 0x2c72050` / `0x2c72560` -> `0x29a6b90`):**
//!    Executes the small (`3_000_000` gas) or big (`30_000_000` gas) EVM block against
//!    `self.ledgers.evm`, supplying live Exchange state to the `#115` deposit filter
//!    (`0x42100c0`, `hype_token` + `evm_token_map`) and CoreWriter user gate
//!    (`0x38c01c4..0x38c0245`, `multi_sig_tracker`, `locus.ust`, `locus.vlt`).
//! 2. **Phase 1 — EVM -> L1 Deposits (`0x2c717d0..0x2c71b52`):**
//!    Runs EVERY extracted `DepositRecord` BEFORE any CoreWriter action, regardless of
//!    transaction order within the block. Each deposit is mapped to `Action::SystemSpotSend`
//!    (`0xbf`) with sender `HYPE_SYSTEM_ADDRESS` (`0x22*20`) for `hype_token` or
//!    `token_system_address(token)` (`0x20 || 0x00*11 || token.to_be_bytes()`) via
//!    `exchange::end_block::SystemSend::sender`.
//! 3. **Phase 2 — CoreWriter v1 Actions (`0x2c71b52..0x2c71cca` -> `0x2c70fe0`):**
//!    Dispatches admitted CoreWriter actions into `self.ledgers` in log order using the
//!    reconstructed `#115` L1 handlers (`Staking`, `usd::system_class_transfer`,
//!    `Vaults`, `Agents`, `builder_approval`, `SystemSpotSend`). Active action IDs whose
//!    full L1 settlement is not yet wired here return `EvmL1EffectOutcome::DeferredUnsupported`
//!    fail-closed rather than reporting `Applied`.

use std::collections::BTreeMap;
use std::fmt;

use action_dispatch::builder_approval::{self, Status as BuilderApprovalStatus};
use clearinghouse::spot_clearinghouse::{HYPERLIQUIDITY_ADDRESS, SpotClearinghouse};
use dex_registry::registry::Pdi;
use evm::core_writer_action::core_writer_action_variant;
use evm::core_writer_gate::CoreWriterUserState;
use evm::deposit_filter::{DepositRecord, token_system_address};
use evm::system::{
    HYPE_SYSTEM_ADDRESS, decode_core_writer_action9, split_core_writer_payload,
};
use evm::{
    BlockOutput, ExecError, ExecutorConfig, HyperEvmSpecId, L1Effect, L1EffectSink,
    ReadPrecompileProvider, Transaction,
};
use exchange::end_block::{SYSTEM_SPOT_SEND, SystemSend};

use crate::block_actions::{
    MIN_BUILDER_BALANCE, STAKING_LIMIT, Staking, TAG_BUILDER_BALANCE, TAG_STAKING_LIMIT,
    native_token, staking_time,
};
use crate::delegation;
use crate::engine::{NodeEngine, chain_to_staking_chain};
use crate::ledgers::Ledgers;
use crate::multi_sig_users::MultiSigUsers;
use crate::perp_ledger::PerpLedger;
use crate::usd;
use crate::user_vaults::{self, Vaults};

/// `#115` `action-dispatch` selector rejection for an out-of-range spot token index on arm 57 (`0xbf`).
const TAG_UNKNOWN_TOKEN: u16 = 0xfa;
/// `#115` `0x2bfd360` blocked destination (`HYPERLIQUIDITY_ADDRESS` or a vault).
const TAG_BLOCKED_DESTINATION: u16 = 0x1c;
/// `#115` `0x2bfd360` insufficient available spot balance (`hold + wei > total`).
const TAG_SPOT_SEND_BALANCE: u16 = 0x106;

/// Error returned by `NodeEngine::build_{small,big}_evm_block_and_apply_to_ledgers`.
#[derive(Debug)]
pub enum EvmL1EffectsError {
    Exec(ExecError),
    Apply(String),
}

impl fmt::Display for EvmL1EffectsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exec(e) => write!(f, "EVM block execution failed: {e:?}"),
            Self::Apply(msg) => write!(f, "L1 effect application failed: {msg}"),
        }
    }
}

impl std::error::Error for EvmL1EffectsError {}

impl From<ExecError> for EvmL1EffectsError {
    fn from(e: ExecError) -> Self {
        Self::Exec(e)
    }
}

/// Which `#115` `0x2c71250` L1 effect was processed after EVM block execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmL1EffectKind {
    /// Phase 1 (`0x2c717d0..0x2c71b52`): EVM deposit translated into `SystemSpotSend` (`0xbf`).
    Deposit {
        tx_index: usize,
        context: [u8; 32],
        source: [u8; 20],
        destination: [u8; 20],
        token: u64,
        amount: u64,
    },
    /// Phase 2 (`0x2c71b52..0x2c71cca`): Admitted CoreWriter v1 action dispatched via `0x2c70fe0`.
    CoreWriterAction {
        tx_index: usize,
        context: [u8; 32],
        user: [u8; 20],
        version: u8,
        action_id: u32,
        action_tag: u64,
    },
}

/// Exact disposition of one `#115` `0x2c71250` L1 effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmL1EffectOutcome {
    /// Mutation applied cleanly to `NodeEngine`'s L1 ledgers.
    Applied,
    /// Rejected cleanly by the `#115` L1 handler with its native error tag.
    Rejected(u16),
    /// Admitted by `#115` CoreWriter parser `0x38bf120`, but full L1 settlement for this
    /// action ID (or L1 -> EVM return transfer) is not yet wired in `hl-node`. Fail-closed:
    /// no state mutation was performed.
    DeferredUnsupported { action_id: u32, action_tag: u64 },
}

/// Per-effect report emitted in exact `#115` `0x2c71250` execution order
/// (all Phase 1 deposits first, then all Phase 2 CoreWriter actions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmL1EffectReport {
    pub kind: EvmL1EffectKind,
    pub outcome: EvmL1EffectOutcome,
}

/// Combined output of executing a HyperEVM block and applying its extracted L1 effects
/// to `NodeEngine`'s real L1 ledgers.
#[derive(Clone, Debug)]
pub struct EvmBlockWithL1EffectsOutput {
    pub block: BlockOutput,
    pub effects: Vec<EvmL1EffectReport>,
}

/// Live read-only view of `Ledgers` matching the three Exchange maps consulted by `#115`
/// `0x38c01c4..0x38c0245` (`multi_sig_tracker`, `locus.ust`, `locus.vlt`).
struct LiveCoreWriterUsers<'a> {
    multi_sig: &'a MultiSigUsers,
    perps: &'a PerpLedger,
    spot: &'a SpotClearinghouse,
    vaults: &'a Vaults,
}

impl CoreWriterUserState for LiveCoreWriterUsers<'_> {
    fn is_multi_sig(&self, user: &[u8; 20]) -> bool {
        self.multi_sig.contains(user)
    }

    fn has_user_state(&self, user: &[u8; 20]) -> bool {
        self.perps.balances.contains_key(user) || self.spot.user_states.contains_key(user)
    }

    fn is_vault(&self, user: &[u8; 20]) -> bool {
        self.vaults.get(user).is_some()
    }
}

/// `L1EffectSink` backed by live read-only `Ledgers` state during `0x29a6b90` EVM block
/// execution, collecting deposits and CoreWriter actions for two-phase `0x2c71250` application.
struct CollectingSink<'a> {
    hype_token: Option<u64>,
    evm_token_map: &'a BTreeMap<[u8; 20], (u64, i8)>,
    users: LiveCoreWriterUsers<'a>,
    collected: Vec<L1Effect>,
}

impl L1EffectSink for CollectingSink<'_> {
    fn apply(&mut self, effect: &L1Effect) {
        self.collected.push(effect.clone());
    }

    fn hype_token(&self) -> Option<u64> {
        self.hype_token
    }

    fn deposit_token(&self, contract: &[u8; 20]) -> Option<(u64, i8)> {
        self.evm_token_map.get(contract).copied()
    }

    fn core_writer_users(&self) -> Option<&dyn CoreWriterUserState> {
        Some(&self.users)
    }
}

fn read_u64_be(word: &[u8]) -> Result<u64, String> {
    let bytes: [u8; 8] = word
        .try_into()
        .map_err(|_| format!("expected 8-byte u64 word, got {}", word.len()))?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_addr(word: &[u8]) -> Result<[u8; 20], String> {
    word.try_into()
        .map_err(|_| format!("expected 20-byte address word, got {}", word.len()))
}

fn read_bool(word: &[u8]) -> Result<bool, String> {
    if word.len() != 1 {
        return Err(format!("expected 1-byte bool word, got {}", word.len()));
    }
    Ok(word[0] != 0)
}

/// Apply `#115` `SystemSpotSend` (`0xbf`, router arm 57, `0x2c10d70 -> 0x2bfd360`) on
/// `SpotClearinghouse`, shared by Phase 1 EVM deposits and Phase 2 CoreWriter action 6.
#[allow(clippy::too_many_arguments)]
fn apply_system_spot_send(
    spot: &mut SpotClearinghouse,
    vaults: &Vaults,
    hype_token: Option<u64>,
    from: [u8; 20],
    destination: [u8; 20],
    token: u64,
    wei: u64,
    is_system_deposit: bool,
) -> Result<EvmL1EffectOutcome, String> {
    let Ok(token_idx) = usize::try_from(token) else {
        return Ok(EvmL1EffectOutcome::Rejected(TAG_UNKNOWN_TOKEN));
    };
    if token_idx >= spot.tokens.len() {
        return Ok(EvmL1EffectOutcome::Rejected(TAG_UNKNOWN_TOKEN));
    }
    if wei >= STAKING_LIMIT {
        return Ok(EvmL1EffectOutcome::Rejected(TAG_STAKING_LIMIT));
    }
    if destination == from {
        return Ok(EvmL1EffectOutcome::Rejected(usd::TAG_SEND_TO_SELF));
    }
    if destination == HYPERLIQUIDITY_ADDRESS || vaults.get(&destination).is_some() {
        return Ok(EvmL1EffectOutcome::Rejected(TAG_BLOCKED_DESTINATION));
    }
    if !is_system_deposit {
        let system = if hype_token == Some(token) {
            HYPE_SYSTEM_ADDRESS
        } else {
            token_system_address(token)
        };
        if destination == system {
            return Ok(EvmL1EffectOutcome::DeferredUnsupported {
                action_id: 6,
                action_tag: SYSTEM_SPOT_SEND,
            });
        }
        if destination == HYPE_SYSTEM_ADDRESS || usd::is_token_system(&destination) {
            return Ok(EvmL1EffectOutcome::Rejected(usd::TAG_SYSTEM_ADDRESS));
        }
    }
    if !spot.spot_hold_fits_total(&from, token_idx, wei) {
        return Ok(EvmL1EffectOutcome::Rejected(TAG_SPOT_SEND_BALANCE));
    }
    let mut change = |account, debit| -> Result<(), String> {
        let balance = spot
            .user_states
            .entry(account)
            .or_default()
            .entry(token_idx)
            .or_default();
        if debit {
            balance.hold = balance
                .hold
                .checked_add(wei)
                .ok_or_else(|| "spot hold overflow".to_string())?;
        }
        balance
            .apply_delta(token_idx, debit, wei, false, |_| None)
            .map(drop)
            .map_err(|e| format!("{e:?}"))
    };
    change(from, true)?;
    change(destination, false)?;
    Ok(EvmL1EffectOutcome::Applied)
}

impl NodeEngine {
    /// Execute a small HyperEVM block (`3_000_000` gas limit, `#115` `0x2c71eb0 -> 0x2c72050`)
    /// and apply all extracted deposits and CoreWriter v1 actions directly to this engine's
    /// L1 ledgers in exact `#115` `0x2c71250` two-phase order (all deposits first, then all
    /// CoreWriter actions), refreshing the BLAKE3 ABCI state root afterwards.
    #[allow(clippy::too_many_arguments)]
    pub fn build_small_evm_block_and_apply_to_ledgers(
        &mut self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        cfg: ExecutorConfig,
        txs: &[Transaction],
        evm_token_map: &BTreeMap<[u8; 20], (u64, i8)>,
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    ) -> Result<EvmBlockWithL1EffectsOutput, EvmL1EffectsError> {
        self.build_evm_block_and_apply_to_ledgers(
            false,
            timestamp,
            raw_base_fee_wei,
            spec_id,
            cfg,
            txs,
            evm_token_map,
            read_provider,
            is_core_writer_action_disabled,
        )
    }

    /// Execute a big HyperEVM block (`30_000_000` gas limit, `#115` `0x2c71eb0 -> 0x2c72560`)
    /// and apply all extracted deposits and CoreWriter v1 actions directly to this engine's
    /// L1 ledgers in exact `#115` `0x2c71250` two-phase order (all deposits first, then all
    /// CoreWriter actions), refreshing the BLAKE3 ABCI state root afterwards.
    #[allow(clippy::too_many_arguments)]
    pub fn build_big_evm_block_and_apply_to_ledgers(
        &mut self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        cfg: ExecutorConfig,
        txs: &[Transaction],
        evm_token_map: &BTreeMap<[u8; 20], (u64, i8)>,
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    ) -> Result<EvmBlockWithL1EffectsOutput, EvmL1EffectsError> {
        self.build_evm_block_and_apply_to_ledgers(
            true,
            timestamp,
            raw_base_fee_wei,
            spec_id,
            cfg,
            txs,
            evm_token_map,
            read_provider,
            is_core_writer_action_disabled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_evm_block_and_apply_to_ledgers(
        &mut self,
        is_big_block: bool,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        cfg: ExecutorConfig,
        txs: &[Transaction],
        evm_token_map: &BTreeMap<[u8; 20], (u64, i8)>,
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    ) -> Result<EvmBlockWithL1EffectsOutput, EvmL1EffectsError> {
        let height = self.evm_head().saturating_add(1);
        let native_idx = native_token(&self.ledgers.spot);
        let hype_token = native_idx.map(|idx| idx as u64);

        let (block, collected) = {
            let Ledgers {
                evm,
                multi_sig,
                perps,
                spot,
                vaults,
                ..
            } = &mut self.ledgers;
            let mut sink = CollectingSink {
                hype_token,
                evm_token_map,
                users: LiveCoreWriterUsers {
                    multi_sig,
                    perps,
                    spot,
                    vaults,
                },
                collected: Vec::new(),
            };
            let block = if is_big_block {
                evm::build_big_evm_block_and_apply_l1_effects(
                    evm,
                    height,
                    timestamp,
                    raw_base_fee_wei,
                    spec_id,
                    cfg.clone(),
                    txs,
                    read_provider,
                    is_core_writer_action_disabled,
                    &mut sink,
                )?
            } else {
                evm::build_small_evm_block_and_apply_l1_effects(
                    evm,
                    height,
                    timestamp,
                    raw_base_fee_wei,
                    spec_id,
                    cfg.clone(),
                    txs,
                    read_provider,
                    is_core_writer_action_disabled,
                    &mut sink,
                )?
            };
            (block, sink.collected)
        };

        self.record_executed_evm_block(
            height,
            timestamp,
            is_big_block,
            raw_base_fee_wei,
            &cfg,
            txs,
            &block,
        );

        let mut deposits: Vec<(usize, DepositRecord)> = Vec::new();
        let mut actions: Vec<(usize, [u8; 32], [u8; 20], u8, u32, Vec<u8>)> = Vec::new();
        for effect in collected {
            match effect {
                L1Effect::Deposit { tx_index, record } => deposits.push((tx_index, record)),
                L1Effect::CoreWriterAction {
                    tx_index,
                    context,
                    user,
                    version,
                    action_id,
                    payload,
                } => actions.push((tx_index, context, user, version, action_id, payload)),
            }
        }

        let mut reports = Vec::with_capacity(deposits.len() + actions.len());

        // Phase 1 (`0x2c717d0..0x2c71b52`): apply ALL EVM -> L1 deposits first.
        for (tx_index, record) in deposits {
            let send = SystemSend {
                context: record.context,
                token: record.token,
                amount: record.amount,
                recipient: record.user,
            };
            let source = send.sender(hype_token);
            let outcome = apply_system_spot_send(
                &mut self.ledgers.spot,
                &self.ledgers.vaults,
                hype_token,
                source,
                record.user,
                record.token,
                record.amount,
                true,
            )
            .map_err(EvmL1EffectsError::Apply)?;
            reports.push(EvmL1EffectReport {
                kind: EvmL1EffectKind::Deposit {
                    tx_index,
                    context: record.context,
                    source,
                    destination: record.user,
                    token: record.token,
                    amount: record.amount,
                },
                outcome,
            });
        }

        // Phase 2 (`0x2c71b52..0x2c71cca` -> `0x2c70fe0`): apply ALL CoreWriter actions second.
        if !actions.is_empty() {
            let time_ms = timestamp.saturating_mul(1_000);
            let now = staking_time(time_ms)
                .ok_or_else(|| EvmL1EffectsError::Apply("EVM block timestamp out of range".into()))?;
            let chain = self.chain;
            let staking_chain = chain_to_staking_chain(chain);
            let Ledgers {
                books,
                perps,
                builder_approvals,
                withdrawals,
                spot,
                agents,
                delegations,
                validators,
                epochs,
                sub_accounts,
                vaults,
                triggers,
                claims,
                coverage,
                spot_trades,
                ..
            } = &mut self.ledgers;

            let phase2_reports = perps
                .with_exchange(books, |venue, perps, _books| {
                    // An approval of an agent reads the volumes.
                    spot_trades.lend(venue);
                    let mut out = Vec::with_capacity(actions.len());
                    for (tx_index, context, user, version, action_id, payload) in actions {
                        let (action_tag, _, _) = core_writer_action_variant(action_id)
                            .ok_or_else(|| format!("inactive CoreWriter action id {action_id}"))?;
                        let outcome = match action_id {
                            2 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 2".to_string())?
                                    .map_err(|e| format!("malformed action 2 payload: {e:?}"))?;
                                let vault = read_addr(words[0])?;
                                let is_deposit = read_bool(words[1])?;
                                let usd = read_u64_be(words[2])?;
                                let mut moves = crate::cum_ledger::Moves::new();
                                let res = vaults.run(
                                    venue,
                                    triggers,
                                    perps,
                                    spot,
                                    &mut moves,
                                    chain,
                                    user,
                                    time_ms,
                                    &user_vaults::Request::Transfer {
                                        vault,
                                        is_deposit,
                                        usd,
                                    },
                                )?;
                                coverage.apply(claims, spot, |_| false, moves);
                                match res {
                                    Ok(_) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            3 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 3".to_string())?
                                    .map_err(|e| format!("malformed action 3 payload: {e:?}"))?;
                                let validator = read_addr(words[0])?;
                                let wei = read_u64_be(words[1])?;
                                let is_undelegate = read_bool(words[2])?;
                                let mut staking = Staking {
                                    chain: staking_chain,
                                    now,
                                    native_token: native_idx,
                                    withdrawals,
                                    delegations,
                                    validators,
                                    epochs,
                                    spot,
                                };
                                match staking.delegate(
                                    user,
                                    delegation::Request {
                                        validator,
                                        wei,
                                        is_undelegate,
                                    },
                                )? {
                                    Ok(()) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            4 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 4".to_string())?
                                    .map_err(|e| format!("malformed action 4 payload: {e:?}"))?;
                                let wei = read_u64_be(words[0])?;
                                let mut staking = Staking {
                                    chain: staking_chain,
                                    now,
                                    native_token: native_idx,
                                    withdrawals,
                                    delegations,
                                    validators,
                                    epochs,
                                    spot,
                                };
                                match staking.deposit(user, wei) {
                                    Ok(()) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            5 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 5".to_string())?
                                    .map_err(|e| format!("malformed action 5 payload: {e:?}"))?;
                                let wei = read_u64_be(words[0])?;
                                let mut staking = Staking {
                                    chain: staking_chain,
                                    now,
                                    native_token: native_idx,
                                    withdrawals,
                                    delegations,
                                    validators,
                                    epochs,
                                    spot,
                                };
                                match staking.withdraw(user, wei) {
                                    Ok(()) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            6 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 6".to_string())?
                                    .map_err(|e| format!("malformed action 6 payload: {e:?}"))?;
                                let destination = read_addr(words[0])?;
                                let token = read_u64_be(words[1])?;
                                let wei = read_u64_be(words[2])?;
                                apply_system_spot_send(
                                    spot,
                                    vaults,
                                    hype_token,
                                    user,
                                    destination,
                                    token,
                                    wei,
                                    false,
                                )?
                            }
                            7 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 7".to_string())?
                                    .map_err(|e| format!("malformed action 7 payload: {e:?}"))?;
                                let ntl = read_u64_be(words[0])?;
                                let to_perp = read_bool(words[1])?;
                                let dex = venue
                                    .dex_registry
                                    .get_mut(Pdi(0))
                                    .map_err(|e| format!("{e:?}"))?;
                                match usd::system_class_transfer(
                                    &mut dex.clearinghouse,
                                    spot,
                                    sub_accounts,
                                    user,
                                    ntl,
                                    to_perp,
                                )? {
                                    Ok(()) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            9 => {
                                let decoded = decode_core_writer_action9(&payload)
                                    .map_err(|e| format!("malformed action 9 payload: {e:?}"))?;
                                let name = (!decoded.string.is_empty()).then_some(decoded.string);
                                let dex = venue
                                    .dex_registry
                                    .get(Pdi(0))
                                    .map_err(|e| format!("{e:?}"))?;
                                let has_account = dex
                                    .clearinghouse
                                    .funding
                                    .accounts
                                    .contains_key(&decoded.address)
                                    || spot.user_states.contains_key(&decoded.address);
                                let volume = sub_accounts
                                    .lend(&[user])
                                    .scaled_volume(user, &venue.open_orders.volumes);
                                match agents.approve(
                                    chain,
                                    time_ms,
                                    user,
                                    volume,
                                    (decoded.address, has_account),
                                    name,
                                )? {
                                    Ok(()) => EvmL1EffectOutcome::Applied,
                                    Err(tag) => EvmL1EffectOutcome::Rejected(tag),
                                }
                            }
                            12 => {
                                let words = split_core_writer_payload(action_id, &payload)
                                    .ok_or_else(|| "missing static spec for action 12".to_string())?
                                    .map_err(|e| format!("malformed action 12 payload: {e:?}"))?;
                                let fee = read_u64_be(words[0])?;
                                let builder = read_addr(words[1])?;
                                if fee >= STAKING_LIMIT {
                                    EvmL1EffectOutcome::Rejected(TAG_STAKING_LIMIT)
                                } else {
                                    let mut rejected_tag = None;
                                    if fee != 0 {
                                        if perps.markets.is_empty() {
                                            return Err(
                                                "approving a builder needs a perpetual DEX".into()
                                            );
                                        }
                                        let dex = venue
                                            .dex_registry
                                            .get(Pdi(0))
                                            .map_err(|e| format!("{e:?}"))?;
                                        let account =
                                            dex.clearinghouse.funding.accounts.get(&builder);
                                        if account.is_some_and(|a| {
                                            a.positions.values().any(|p| p.size != 0)
                                        }) {
                                            return Err(
                                                "approving a builder with a position is not implemented"
                                                    .into(),
                                            );
                                        }
                                        if account.map_or(0, |a| a.cross_balance)
                                            < MIN_BUILDER_BALANCE
                                        {
                                            rejected_tag = Some(TAG_BUILDER_BALANCE);
                                        }
                                    }
                                    if let Some(tag) = rejected_tag {
                                        EvmL1EffectOutcome::Rejected(tag)
                                    } else {
                                        match builder_approval::approve(
                                            builder_approvals,
                                            user,
                                            builder,
                                            fee,
                                        ) {
                                            BuilderApprovalStatus::Accepted => {
                                                EvmL1EffectOutcome::Applied
                                            }
                                            refused => {
                                                EvmL1EffectOutcome::Rejected(refused as u16)
                                            }
                                        }
                                    }
                                }
                            }
                            _ => EvmL1EffectOutcome::DeferredUnsupported {
                                action_id,
                                action_tag,
                            },
                        };
                        out.push(EvmL1EffectReport {
                            kind: EvmL1EffectKind::CoreWriterAction {
                                tx_index,
                                context,
                                user,
                                version,
                                action_id,
                                action_tag,
                            },
                            outcome,
                        });
                    }
                    spot_trades.take_back(venue);
                    Ok(out)
                })
                .map_err(EvmL1EffectsError::Apply)?;
            reports.extend(phase2_reports);
        }

        self.refresh_state_root();
        Ok(EvmBlockWithL1EffectsOutput {
            block,
            effects: reports,
        })
    }
}
