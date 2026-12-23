//! Account branches reached from the central #115 handlers. All keyed effects
//! here use the original caller passed on by the admission wrapper.
use crate::{
    builder_approval, display_name_state, referral_code,
    selection::{ActionView, DispatchError, HandlerContext, HandlerResult},
    set_referrer,
};
use action_wire::{error_display::ACTION_SUCCESS_TAG, Address};
use node115_staking::{JailingTime, QueuedWithdrawal, StakingChain};
use rust_decimal::{prelude::ToPrimitive, Decimal};
use std::collections::{BTreeMap, BTreeSet};

/// The referral code index is shared by registration and assignment. Reward
/// rows for claiming preserve the iterator order supplied by the caller.
#[derive(Default, Debug)]
pub struct AccountState {
    /// Primary, named, reverse and pending-removal indexes at +0x3af0.
    pub agents: crate::agent::State,
    /// Exchange +0x3968. The only admitted token is zero.
    pub aqav2_roles: BTreeMap<Address, action_wire::user::Aqav2Role>,
    pub borrow_lend: crate::account_preparation::borrow_lend::Windows,
    pub windows: crate::account_windows::State,
    pub vaults: crate::vault::State,
    pub sub_accounts: crate::sub_accounts::SubAccounts,
    pub fees: crate::fees::Parameters,
    /// Exchange +0xd8 and the outcome switches at +0x2a8..=+0x2aa.
    pub outcomes: crate::outcome::State,
    /// 0x2c2cb40 updates the original user's deadline and preserves the count.
    pub scheduled_cancels: crate::schedule_cancel::Tracker,
    /// Exchange +0xb50 counts converted rows before per-order cancellation.
    pub cancellation_count: u64,
    /// Exchange +0x4288, copied even for an empty batch from a tracked user.
    pub last_tracked_cancel: Option<set_referrer::Moment>,
    /// Exchange +0x3f08. A full publication store supersedes the detached
    /// read-only snapshot projection in HandlerContext when present.
    pub epochs: Option<crate::force_epoch::Epochs>,
    pub staking: node115_staking::DelegationState,
    /// CSigner handler at exchange +0xd88 (0x2c175f8).
    pub jailing: node115_staking::JailingState,
    /// Independent trackers at exchange +0x3d98 and +0x3e50.
    pub l1_hash_votes: crate::digest_vote::Tracker,
    pub abci_digest_votes: crate::digest_vote::Tracker,
    /// Bridge +0x80, keyed by withdrawal user and nonce.
    pub bridge_withdrawals:
        BTreeMap<bridge::BridgeRequestKey, crate::withdrawal_signing::WithdrawalVotes>,
    /// Bridge +0xb8 and +0x1a0 for finalized withdrawal votes (arm 47).
    pub finalization_votes: bridge::raw_signature_tracker::RawSignatureTracker,
    pub finished_withdrawals: BTreeMap<bridge::BridgeRequestKey, [u8; 12]>,
    /// LinkStakingUser relationships at exchange +0x40a0.
    pub staking_links: BTreeMap<Address, node115_staking::link_staking_state::Link>,
    /// Keys inserted at +0xb78 by actions since the borrowed admission snapshot.
    pub added_restrictions: BTreeSet<Address>,
    /// Exchange +0x38e0. None is the disabled auction sentinel.
    pub gossip_slots: Option<Vec<crate::gossip_bid::Slot>>,
    /// Staking +0x130. Voter weight and locks use the same rows as arms 34 and 61.
    pub proposals: BTreeMap<[u8; 32], crate::governance::Proposal>,
    pub staking_locks: BTreeMap<Address, JailingTime>,
    pub pending_counts: BTreeMap<Address, u64>,
    pub withdrawals: BTreeMap<JailingTime, Vec<QueuedWithdrawal>>,
    /// DEX 0 account and position inputs to 0x446bdd0.
    pub weight_ledger: Option<node115_quantity_source::Context>,
    /// Counter at +0x28 in a user record from exchange +0x968.
    pub request_weights: BTreeMap<Address, u64>,
    /// +0x3988, written at 0x2c14944 by 0x2dbf9f0.
    pub validator_status: BTreeMap<Address, (set_referrer::Moment, [u8; 21])>,
    /// Exchange +0x37f0 +0x10. Each stream entry contains the rate and
    /// three exchange clock words. A later submission replaces both.
    pub validator_rates: BTreeMap<Address, (f64, set_referrer::Moment)>,
    pub names: BTreeMap<Address, String>,
    pub referrals: referral_code::State,
    pub referred: BTreeMap<Address, set_referrer::User>,
    pub referral_period_ms: u64,
    pub rewards: crate::rewards::RewardLedger,
    pub approvals: builder_approval::Users,
    /// Signed summary returned by 0x3beb980 for the builder on DEX 0.
    pub builder_summaries: BTreeMap<Address, i64>,
}

/// 0x43099f0 followed by 0x5c44b40 in both the stream and settlement paths.
pub fn decimal_f64(text: &str) -> Result<f64, DispatchError> {
    Decimal::from_str_exact(text)
        .ok()
        .or_else(|| Decimal::try_from(text.parse::<f64>().ok()?).ok())
        .ok_or(DispatchError::Rejected(0xb0))?
        .to_f64()
        .ok_or(DispatchError::Rejected(0xaf))
}

/// 0x421e240 calls 0x43099f0 on the substring before the final percent
/// sign. Failed exact decimal parses try binary64, then Decimal::from_f64.
/// Decimal::fract rejects even a positive sub-unit remainder.
pub fn builder_fee(text: &str) -> Result<u64, DispatchError> {
    let bad = DispatchError::Rejected(0x13b);
    let number = text.strip_suffix('%').ok_or(bad)?;
    let decimal = Decimal::from_str_exact(number)
        .ok()
        .or_else(|| Decimal::try_from(number.parse::<f64>().ok()?).ok())
        .ok_or(bad)?;
    let scaled = decimal.checked_mul(Decimal::from(1000)).ok_or(bad)?;
    if scaled.is_sign_negative() || !scaled.fract().is_zero() {
        return Err(bad);
    }
    u64::try_from(scaled)
        .ok()
        .filter(|n| *n < i64::MAX as u64)
        .ok_or(bad)
}

fn status<R>(code: u16) -> Result<HandlerResult<R>, DispatchError> {
    if code == ACTION_SUCCESS_TAG {
        Ok(HandlerResult::Success)
    } else {
        Err(DispatchError::Rejected(code))
    }
}

pub(crate) fn staking_chain(context: &HandlerContext) -> Result<StakingChain, DispatchError> {
    match context.mode_b9a {
        0 => Ok(StakingChain::Local),
        1 => Ok(StakingChain::Sandbox),
        2 => Ok(StakingChain::Testnet),
        3 => Ok(StakingChain::Mainnet),
        other => Err(DispatchError::InvalidChain(other)),
    }
}

pub(crate) fn staking_time(context: &HandlerContext) -> Result<JailingTime, DispatchError> {
    let (days, seconds, nanos) = context.now.ok_or(DispatchError::MissingTime)?.parts();
    Ok(JailingTime::new(days, seconds, nanos))
}

pub mod cancellation_calls;
pub mod cancellation_inputs;
pub mod market_users;
pub mod markets;
pub mod scheduled;

impl markets::Visit {
    /// Resolve a market event against its book. Trigger visits use a separate map.
    pub fn market_user<'a>(
        self,
        book: &[market_users::MarketUsers<'a>],
    ) -> Option<&'a market_users::MarketValue> {
        match self {
            Self::Market(index, user, _) => book.get(index)?.lookup(&user),
            Self::Triggers(..) => None,
        }
    }
}

/// Node #115 request (0x2c78640) and finalization (0x469fe90).
/// Both the dispatch state and a local block use the live balance index.
pub fn apply_staking_link(
    links: &mut BTreeMap<Address, node115_staking::link_staking_state::Link>,
    balances: &BTreeMap<Address, u64>,
    original: Address,
    peer: Address,
    mode: u8,
) -> Result<(), node115_staking::link_staking_state::Error> {
    use node115_staking::link_staking_state::{apply, Outcome, State};
    let mut state = State {
        links: std::mem::take(links),
        ..Default::default()
    };
    // 0x2c78731 looks up just this key. A zero balance still counts.
    if mode == 0 && balances.contains_key(&peer) {
        state.staked.insert(peer);
    }
    let result = apply(&mut state, peer, original, mode);
    *links = state.links;
    match result {
        Outcome::Accepted => Ok(()),
        Outcome::Rejected(error) => Err(error),
    }
}

impl AccountState {
    pub(crate) fn link_staking<R>(
        &mut self,
        original: Address,
        peer: Address,
        mode: u8,
    ) -> Result<HandlerResult<R>, DispatchError> {
        apply_staking_link(
            &mut self.staking_links,
            &self.staking.user_balances,
            original,
            peer,
            mode,
        )
        .map(|()| HandlerResult::Success)
        .map_err(DispatchError::LinkStaking)
    }

    /// 0x3c3f420 either returns immediately or replaces the timestamp.
    pub(crate) fn modify_staking_user<R>(
        &mut self,
        original: Address,
        flag: u8,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        if flag != 0 {
            let now = staking_time(context)?;
            let seconds = match staking_chain(context)? {
                StakingChain::Sandbox | StakingChain::Testnet => 300,
                StakingChain::Local => 31_557_600,
                StakingChain::Mainnet => return Err(DispatchError::Rejected(0x91)),
            };
            let until =
                now.add_seconds(seconds)
                    .min(JailingTime::new(95_745_399, 86_399, 999_999_999));
            self.staking.user_balances.entry(original).or_default();
            self.staking_locks.insert(original, until);
        }
        Ok(HandlerResult::Success)
    }

    pub(crate) fn schedule_cancel<R>(
        &mut self,
        user: Address,
        deadline: Option<u64>,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use crate::schedule_cancel::{request, Moment};
        let (days, seconds, nanos) = context.now.ok_or(DispatchError::MissingTime)?.parts();
        // Both projections validate the same CE day, second and nanosecond ranges.
        let now = Moment::new(days, seconds, nanos).ok_or(DispatchError::MissingTime)?;
        let result = request(
            &mut self.scheduled_cancels,
            &context.cancel_volumes,
            user,
            deadline,
            now,
        );
        if let crate::schedule_cancel::Outcome::InsufficientVolume { reported } = result {
            return Err(DispatchError::ScheduleCancelVolume {
                reported_bits: reported.to_bits(),
            });
        }
        status(result.native_tag())
    }

    /// 0x235a050 and 0x294ceb0. The additional category is charged
    /// before the caller commits the corresponding deployment.
    pub(crate) fn required_stake(
        &self,
        original: Address,
        context: &HandlerContext,
        additional: Option<node115_staking::StakeRequirementCategory>,
    ) -> Result<(StakingChain, u64), DispatchError> {
        use node115_staking::{category_required_stake, StakeRequirementCategory};
        let chain = staking_chain(context)?;
        let mut counts = *context
            .stake_counts
            .get(&original)
            .ok_or(DispatchError::MissingStakeCounts(original))?;
        // 0x2c592c5 looks up the same map written at 0x2962a25.
        if self.aqav2_roles.contains_key(&original) {
            counts[2] = 1;
        }
        // Category 3 is the live venue +0x4c byte at 0x420e615.
        if let Some(venue) = self.outcomes.venues.get(&original) {
            counts[3] = u64::from(venue.active);
        } else if additional == Some(StakeRequirementCategory::Category3) {
            counts[3] = 0;
        }
        // 0x2c69863 returns a partial vector on multiplication error. The
        // caller discards it before entering the reporting loop at 0x2c698d0.
        let mut products = [0; StakeRequirementCategory::ALL.len()];
        for category in StakeRequirementCategory::ALL {
            let i = category.index();
            products[i] = category_required_stake(chain, category, counts[i], additional)
                .map_err(|error| DispatchError::Rejected(error.native_tag()))?;
        }
        let required = products.into_iter().fold(0u64, |sum, part| {
            sum.checked_add(part).unwrap_or_else(|| {
                if let Some(report) = context.report_stake_sum_overflow {
                    report();
                }
                u64::MAX
            })
        });
        Ok((chain, required))
    }

    /// 0x3c3bf50 with EDX zero. Returns liquid, pending and available.
    pub(crate) fn stake_balances(&self, original: Address) -> Option<(u64, u64, u64)> {
        let liquid = self
            .staking
            .user_balances
            .get(&original)
            .copied()
            .unwrap_or(0);
        let pending = self
            .staking
            .pending_withdrawals
            .get(&original)
            .copied()
            .unwrap_or(0);
        // 0x4221a90 maps a failed checked sum (0x434f410) to zero.
        let delegated = self
            .staking
            .user_delegations
            .get(&original)
            .and_then(|rows| {
                rows.values()
                    .try_fold(0u64, |sum, d| sum.checked_add(d.amount))
            })
            .unwrap_or(0);
        let available = liquid.checked_add(delegated)?.saturating_sub(pending);
        Some((liquid, pending, available))
    }

    /// 0x2c697a0 collects all four stake requirements without incrementing
    /// any category. Only the reduction across successful products saturates.
    pub(crate) fn withdraw<R>(
        &mut self,
        original: Address,
        amount: u64,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use node115_staking::{
            PendingWithdrawalSummary, WithdrawalQueueError, WithdrawalQueueState,
            TAG_INSUFFICIENT_WITHDRAW_BALANCE,
        };
        use DispatchError::Rejected;
        if !self.staking.native_token_exists {
            return Err(Rejected(0x10a));
        }
        if amount == 0 {
            return Err(Rejected(0x31));
        }
        let (chain, required) = self.required_stake(original, context, None)?;
        let now = staking_time(context)?;
        if let Some(&until) = self.staking_locks.get(&original) {
            if now < until {
                return Err(DispatchError::Withdrawal(
                    WithdrawalQueueError::LongTermStakingLocked { until },
                ));
            }
            self.staking_locks.remove(&original);
        }

        // 0x3c3bd7e adds the requirement, not pending wei. The latter
        // is subtracted inside 0x3c3bf50, before the queue checks liquidity.
        let low = Rejected(TAG_INSUFFICIENT_WITHDRAW_BALANCE);
        let needed = required.checked_add(amount).ok_or(low)?;
        let (liquid, pending, available) = self.stake_balances(original).ok_or(low)?;
        if needed > available {
            return Err(low);
        }

        // Project the shared +0x228 and +0x268 records for this user only.
        // Preserve earlier queued entries even when enqueue rejects.
        let count = self.pending_counts.get(&original).copied().unwrap_or(0);
        let mut queue = WithdrawalQueueState {
            user_balances: BTreeMap::from([(original, liquid)]),
            pending_by_user: BTreeMap::from([(
                original,
                PendingWithdrawalSummary {
                    pending_wei: pending,
                    pending_count: count,
                },
            )]),
            queue_by_maturity: std::mem::take(&mut self.withdrawals),
            ..Default::default()
        };
        let result = queue.queue_withdrawal(chain, now, original, amount);
        self.withdrawals = queue.queue_by_maturity;
        result.map_err(|e| match e {
            WithdrawalQueueError::InsufficientBalance => low,
            _ => DispatchError::Withdrawal(e),
        })?;
        let row = queue.pending_by_user[&original];
        self.staking
            .pending_withdrawals
            .insert(original, row.pending_wei);
        self.pending_counts.insert(original, row.pending_count);
        Ok(HandlerResult::Success)
    }

    /// 0x2c060b0 passes the original user, a local validator copy and the
    /// raw mode byte to 0x2c68bb0. Values above one have a separate path.
    pub(crate) fn delegate<R>(
        &mut self,
        original: Address,
        validator: Address,
        amount: u64,
        mode: u8,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use node115_staking::DelegationError;
        if !self.staking.native_token_exists {
            return Err(DispatchError::Rejected(
                DelegationError::NativeTokenMissing.native_tag(),
            ));
        }
        if amount == 0 {
            return Err(DispatchError::Rejected(
                DelegationError::ZeroAmount.native_tag(),
            ));
        }
        self.staking
            .handle_token_delegate(
                staking_chain(context)?,
                staking_time(context)?,
                original,
                validator,
                amount,
                mode,
            )
            .map_err(|e| match e {
                DelegationError::LockupActive { .. }
                | DelegationError::SelfDelegationInsufficient { .. } => {
                    DispatchError::Delegation(e)
                }
                _ => DispatchError::Rejected(e.native_tag()),
            })?;
        Ok(HandlerResult::Success)
    }

    /// 0x2c69b70 through its call to 0x447db40. The product overflow exit
    /// writes only the tag. The subsequent range check also writes the product.
    pub(crate) fn debit_weight(
        &mut self,
        original: Address,
        beneficiary: Address,
        weight: u64,
        state: &crate::checks::TradingState,
    ) -> Result<u64, DispatchError> {
        use DispatchError::{MissingDexRoot, Overflow, Quantity, Rejected};
        if state.dexes.is_empty() {
            return Err(MissingDexRoot);
        }
        if !state.users.contains_key(&beneficiary) {
            return Err(Rejected(crate::checks::MISSING_USER));
        }
        let fee = weight.checked_mul(500).ok_or(Rejected(0x154))?;
        if fee >= crate::admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD {
            return Err(Overflow(fee));
        }
        let ledger = self.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
        let available = node115_quantity_source::quantity(ledger, original).map_err(Quantity)?;
        if available < fee {
            return Err(Rejected(0x35));
        }
        // The signed account base at +0x48 is also the input to the next
        // quantity computation. The diagnostic path saturates on overflow.
        let row = ledger.accounts.entry(original).or_default();
        row.base = row.base.saturating_sub(fee as i64);
        Ok(fee)
    }

    pub(crate) fn set_name<R>(
        &mut self,
        user: Address,
        name: &str,
    ) -> Result<HandlerResult<R>, DispatchError> {
        status(display_name_state::set_name(&mut self.names, user, name.into()) as u16)
    }

    pub(crate) fn register<R>(
        &mut self,
        user: Address,
        code: &str,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let reply = referral_code::register(&mut self.referrals, user, code);
        status(reply.error.unwrap_or(ACTION_SUCCESS_TAG))
    }

    pub(crate) fn refer<R>(
        &mut self,
        user: Address,
        code: &str,
        now: set_referrer::Moment,
    ) -> Result<HandlerResult<R>, DispatchError> {
        status(self.assign_referrer(user, code, now) as u16)
    }

    /// Project the queried owner into 0x3c17590's state. Entry creation can
    /// precede a refusal. Only a successful write replaces a history timestamp.
    pub fn assign_referrer(
        &mut self,
        user: Address,
        code: &str,
        now: set_referrer::Moment,
    ) -> set_referrer::Status {
        let owner = self.referrals.codes.get(code).copied();
        let mut state = set_referrer::State {
            codes: std::mem::take(&mut self.referrals.codes),
            users: std::mem::take(&mut self.referred),
            period_millis: self.referral_period_ms,
            ..Default::default()
        };
        if let Some(owner) = owner {
            if let Some(row) = self.referrals.referrers.get(&owner) {
                state.referrers.insert(
                    owner,
                    set_referrer::Referrer {
                        history: BTreeMap::new(),
                        remaining: row.remaining,
                        bucket: row.bucket,
                        configured_quota: row.configured_quota,
                    },
                );
            }
        }
        let result = set_referrer::set_referrer(&mut state, user, code, now);
        self.referrals.codes = state.codes;
        self.referred = state.users;
        for (key, row) in state.referrers {
            let stored = self.referrals.referrers.get_mut(&key).unwrap();
            stored.remaining = row.remaining;
            stored.bucket = row.bucket;
            for (address, moment) in row.history {
                let (days, seconds, nanos) = moment.parts();
                let date = node115_daycount_date::node115_date_from_ce_days(days);
                stored.history.insert(address, [date, seconds, nanos]);
            }
        }
        result
    }

    /// The zero path at 0x2c6905a skips the root, lookup and signed gate.
    pub(crate) fn approve<R>(
        &mut self,
        user: Address,
        action: ActionView<'_>,
        system: bool,
        has_dex: bool,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let (offset, fee) = if system {
            (
                0x10,
                u64::from_le_bytes(
                    action
                        .bytes
                        .get(8..16)
                        .ok_or(DispatchError::Truncated)?
                        .try_into()
                        .unwrap(),
                ),
            )
        } else {
            (0x48, builder_fee(action.text(8)?)?)
        };
        let builder: Address = action
            .bytes
            .get(offset..offset + 20)
            .ok_or(DispatchError::Truncated)?
            .try_into()
            .unwrap();
        if fee != 0 {
            if !has_dex {
                return Err(DispatchError::MissingDexRoot);
            }
            let summary = self
                .builder_summaries
                .get(&builder)
                .ok_or(DispatchError::MissingSummary(builder))?;
            if *summary < 100_000_000 {
                return Err(DispatchError::Rejected(0x138));
            }
        }
        status(builder_approval::approve(&mut self.approvals, user, builder, fee) as u16)
    }
}
