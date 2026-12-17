//! Node #115 vault handlers. The vault map key, stored vault address and
//! leader are distinct inputs to the identity checks.
use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    checks::{Market, TradingState},
    selection::{load, ActionView, Admission, DispatchError, HandlerArgs, HandlerResult},
    selection::{
        DispatchError::{
            InvalidReference, MissingDexRoot, MissingTime, Overflow, Quantity, Rejected,
            UnknownVault, VaultArithmetic,
        },
        HandlerContext,
    },
    set_referrer::Moment,
};
use action_wire::Address;
use node115_quantity_source::{quantity, Context};
use vaults::{
    address::{caller_address, CallerReject, CreateVaultRequest},
    deposit::{vault_move_core, DepositorRecord, MoveOutcome, MoveRequest, MoveState},
    lifecycle::{aggregate_vault_equity, validate_new_vault},
    weight_update::{continuation_after_normal_prepass, Value},
};

pub mod netting;
mod settlement;
mod withdrawal;
use std::collections::{BTreeMap, BTreeSet};
pub use withdrawal::{CloseOrder, RestingOrder, WithdrawalBook};

#[derive(Debug, Default)]
pub struct Vault {
    pub address: Address,
    pub leader: Address,
    pub mode: u32,
    pub name: String,
    pub description: String,
    pub created: Option<Moment>,
    pub commission: f64,
    pub lockup_seconds: u32,
    pub entries: BTreeMap<Address, DepositorRecord>,
    pub children: BTreeSet<Address>,
    pub closed: bool,
    pub allow_deposits: bool,
    pub always_close_on_withdraw: bool,
    /// Byte +0xb7, tested for token-zero supply and withdrawal at 0x2c75154
    /// and for direct class transfers at 0x2a830b5.
    pub borrow_lend_enabled: bool,
}

#[derive(Debug, Default)]
pub struct State {
    /// Exchange +0xa18. Both native index representations return this row.
    pub rows: BTreeMap<Address, Vault>,
    /// Account keys in the +0x60 tables of the other DEXes.
    pub other_dex_users: BTreeSet<Address>,
    /// DEX 0 price +0x4e0 and signed aggregate +0x4a8.
    pub price: Option<f64>,
    pub aggregate: i64,
    /// Contributions to 0x44a9430 beyond the signed account base.
    pub equity_inputs: BTreeMap<Address, Equity>,
    /// +0x7d8 fee configuration and accumulator at +0x178.
    pub fee_routes: Option<FeeRoutes>,
    pub fee_value: i64,
    /// +0x42a0 and +0x4240, +0x4248. None models no previous transfer.
    pub last_transfer: Option<Moment>,
    pub child_limit: u64,
    pub child_used: u64,
    /// +0x1100 and +0x4238 when +0x10f8 is set.
    pub minimum: Option<(i64, f64)>,
}

fn address(action: &ActionView<'_>, at: usize) -> Result<Address, DispatchError> {
    Ok(action
        .bytes
        .get(at..at + 20)
        .ok_or(DispatchError::Truncated)?
        .try_into()
        .unwrap())
}

impl State {
    pub(crate) fn modify<R>(
        &mut self,
        action: &ActionView<'_>,
        user: Address,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let key = address(action, 10)?;
        let row = self
            .rows
            .get_mut(&key)
            .ok_or(DispatchError::UnknownVault(key))?;
        if row.leader != user {
            return Err(DispatchError::Rejected(0x11));
        }
        // 0x2bde607 skips both writes but returns 0x1a2 on a stale row.
        if row.address == key {
            let flags = &action.bytes[8..10];
            if flags.iter().any(|&flag| flag > 2) {
                return Err(DispatchError::InvalidRows);
            }
            if flags[0] != 2 {
                row.allow_deposits = flags[0] != 0;
            }
            if flags[1] != 2 {
                row.always_close_on_withdraw = flags[1] != 0;
            }
        }
        Ok(HandlerResult::Success)
    }
}

impl Admission<'_> {
    pub(crate) fn net_child_vault_positions<'a>(
        &self,
        action: &ActionView<'a>,
        user: Address,
    ) -> Result<Option<HandlerArgs<'a>>, DispatchError> {
        use DispatchError::{InvalidRows, MissingDexRoot, NamedDexPerp, Rejected, UnknownVault};
        // 0x273f68f visits the second B-tree first. The cap on the first
        // tree is checked only after the last market has been validated.
        let count = load(action.bytes, 0x30, 8)? as usize;
        if count > 10_000 {
            return Err(Rejected(0x158));
        }
        let assets = action.rows.get(..count * 4).ok_or(InvalidRows)?;
        let mut perps = BTreeSet::new();
        let mut last = None;
        for word in assets.chunks_exact(4) {
            let asset = u32::from_le_bytes(word.try_into().unwrap());
            if last.is_some_and(|prev| prev >= asset) {
                return Err(InvalidRows);
            }
            last = Some(asset);
            let Market::Perp(index) = self.selector.market(self.state, asset)? else {
                // 0x273fb7f branches before r13 is loaded with the index.
                return Err(Rejected(0x174));
            };
            if self.state.dexes[index / 10_000].name.is_some() {
                return Err(NamedDexPerp(index));
            }
            perps.insert(index);
        }
        let count = load(action.bytes, 0x18, 8)? as usize;
        if count > 10_000 {
            return Err(Rejected(0x158));
        }
        let keys = &action.rows[assets.len()..];
        if keys.len() != count * 20 {
            return Err(InvalidRows);
        }
        let mut children = BTreeSet::new();
        for row in keys.chunks_exact(20) {
            let key: Address = row.try_into().unwrap();
            if children.last().is_some_and(|last| *last >= key) {
                return Err(InvalidRows);
            }
            children.insert(key);
        }
        let parent = self
            .accounts
            .vaults
            .rows
            .get(&user)
            .ok_or(UnknownVault(user))?;
        if parent.mode != 2 {
            return Err(Rejected(0x18));
        }
        if !children.is_subset(&parent.children) {
            return Err(Rejected(0x1b));
        }
        if self.state.dexes.is_empty() {
            return Err(MissingDexRoot);
        }
        // 0x447ae0c returns an empty result before visiting any positions.
        if children.len() <= 1 || perps.is_empty() {
            return Ok(None);
        }
        Ok(Some(HandlerArgs::NetChildVaultPositions(
            netting::Request { children, perps },
        )))
    }
}

/// Ordered recipients at +0x48 followed by the remainder address at +0x98.
/// Their order matters when keys alias or an accumulator saturates.
#[derive(Debug)]
pub struct FeeRoutes {
    pub rates: Vec<(Address, f64)>,
    pub remainder: Address,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Equity {
    /// Signed contribution from positions to the DEX 0 base conversion.
    pub positions: i64,
    pub held: u64,
    pub extra: Option<(u8, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Create(CreateVaultRequest),
    Transfer { amount: u64, deposit: bool },
}

/// Carries the validated inputs across the class-dependent account preparation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub class: u8,
    pub user: Address,
    pub key: Address,
    request: Request,
}

impl Prepared {
    pub fn request(&self) -> &Request {
        &self.request
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    user: Address,
    key: Address,
    now: Moment,
    taken: i64,
    ratio_bits: u64,
    close_ratio_bits: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Prepare(Prepared),
    Withdrawal(Withdrawal),
    Created(Address),
    Applied,
}

fn change(ledger: &mut Context, user: Address, delta: i64) {
    let cell = &mut ledger.accounts.entry(user).or_default().base;
    *cell = cell.saturating_add(delta);
}

// 0x44812b0 and the inlined sites at 0x2c3e074 and 0x2bddfe1.
fn converted(amount: i64, price: f64) -> i64 {
    const MAX: i64 = 0x147ae147ae147ae;
    vaults::finite_clamp_i64(amount as f64 * price).clamp(-MAX, MAX)
}

fn record(state: &mut TradingState, key: Address, primary: i64, secondary: i64) {
    state.users.entry(key).or_insert(None);
    for (map, amount) in [
        (&mut state.user_value, primary),
        (&mut state.secondary_value, secondary),
    ] {
        let cell = map.entry(key).or_default();
        *cell = cell.saturating_add(amount / 10_000);
    }
}

fn pack(now: Moment) -> [u8; 12] {
    let (days, seconds, nanos) = now.parts();
    let mut raw = [0; 12];
    raw[..4].copy_from_slice(&node115_daycount_date::node115_date_from_ce_days(days).to_le_bytes());
    raw[4..8].copy_from_slice(&seconds.to_le_bytes());
    raw[8..].copy_from_slice(&nanos.to_le_bytes());
    raw
}

impl State {
    fn base(&self, ledger: &Context, key: Address) -> i64 {
        let base = ledger.accounts.get(&key).map_or(0, |v| v.base);
        base.saturating_add(self.equity_inputs.get(&key).map_or(0, |v| v.positions))
    }

    fn equity(&self, ledger: &Context, key: Address) -> i64 {
        let input = self.equity_inputs.get(&key).copied().unwrap_or_default();
        let (flag, extra) = input.extra.unwrap_or_default();
        vaults::amount::vault_amount(
            Some(self.base(ledger, key)),
            0,
            input.held,
            input.extra.is_some(),
            flag,
            extra,
        )
        .value
    }

    fn total(&self, ledger: &Context, row: &Vault) -> i64 {
        let children: Vec<_> = row.children.iter().copied().collect();
        aggregate_vault_equity(row.address, row.mode, &children, |key| {
            self.equity(ledger, key)
        })
        .0
    }

    /// 0x4479590, with a zero first amount for creation. It computes each
    /// share against the full fee, then pays the signed remainder.
    fn pay_fee(&mut self, ledger: &mut Context, fee: i64, price: f64, named: bool) {
        let mut remaining = fee;
        let recipient = if named {
            [0xfe; 20]
        } else {
            let routes = self.fee_routes.as_ref().unwrap();
            for &(key, rate) in &routes.rates {
                let value = vaults::finite_clamp_i64(fee as f64 * rate);
                remaining = remaining.saturating_sub(value);
                change(ledger, key, value);
            }
            routes.remainder
        };
        change(ledger, recipient, remaining);
        self.fee_value = self.fee_value.saturating_add(converted(fee, price));
    }

    fn create(
        &mut self,
        state: &mut TradingState,
        ledger: &mut Context,
        user: Address,
        key: Address,
        request: CreateVaultRequest,
        ctx: &HandlerContext,
    ) -> Result<Step, DispatchError> {
        const FEE: u64 = 10_000_000_000;
        let initial = request.initial_usd;
        if quantity(ledger, user).map_err(Quantity)? < initial + FEE {
            return Err(Rejected(0x15a));
        }
        if request.max_usdc_fee.unwrap_or(0) < FEE {
            return Err(Rejected(0x15b));
        }
        let name = request.name.to_lowercase();
        if self.rows.values().any(|v| v.name.to_lowercase() == name) {
            return Err(Rejected(0x1a));
        }
        if self.rows.contains_key(&key) {
            return Err(DispatchError::DuplicateVault(key));
        }
        let config = validate_new_vault(
            initial,
            &request.name,
            &request.description,
            ctx.mode_b9a,
            false,
        )
        .map_err(|err| Rejected(err.tag()))?;
        let now = ctx.now.ok_or(MissingTime)?;
        let named = state.dexes.first().ok_or(MissingDexRoot)?.name.is_some();
        if !named && self.fee_routes.is_none() {
            return Err(InvalidReference(0x7d8));
        }
        let price = self.price.ok_or(InvalidReference(0x4e0))?;
        let handoff = vaults::create_context::after_wrapper_checks(user, key);
        let mut row = Vault {
            address: handoff.lookup_identity,
            leader: handoff.retained_identity,
            mode: handoff.raw_mode as u32,
            name: request.name,
            description: request.description,
            created: Some(now),
            commission: config.leader_commission,
            lockup_seconds: config.lockup_seconds as u32,
            allow_deposits: handoff.policy_byte != 0,
            ..Default::default()
        };
        let movement = self.deposit(ledger, &row, user, initial, now, true)?;
        row.entries = movement.entries;
        self.aggregate = movement.global_balance;
        self.rows.insert(key, row);
        change(ledger, user, -(FEE as i64));
        self.pay_fee(ledger, FEE as i64, price, named);
        let cost = converted(FEE as i64, price);
        record(state, user, -cost, -cost);
        let value = converted(initial as i64, price);
        record(state, key, value, value);
        record(state, user, 0, -value);
        Ok(Step::Created(key))
    }

    fn deposit(
        &self,
        ledger: &mut Context,
        row: &Vault,
        user: Address,
        amount: u64,
        now: Moment,
        bypass: bool,
    ) -> Result<MoveState, DispatchError> {
        let req = MoveRequest {
            depositor: user,
            leader: row.leader,
            vault: row.address,
            raw_mode: row.mode.into(),
            policy_byte: row.allow_deposits.into(),
            bypass_leader_check: bypass,
            amount: amount as i64,
            depositor_available: quantity(ledger, user).map_err(Quantity)?,
            child_vaults: row.children.iter().copied().collect(),
            timestamp_aux: pack(now),
        };
        let mut movement = MoveState {
            global_balance: self.aggregate,
            entries: row.entries.clone(),
        };
        let result = vault_move_core(
            &req,
            &mut movement,
            |key| self.equity(ledger, key),
            rebalance,
        );
        match result {
            MoveOutcome::Rejected { reason } => return Err(Rejected(reason)),
            MoveOutcome::Accepted {
                vault_equity_before,
                ..
            } if vault_equity_before.checked_add(req.amount).is_some() => {}
            _ => return Err(VaultArithmetic),
        }
        change(ledger, user, -req.amount);
        change(ledger, row.address, req.amount);
        Ok(movement)
    }
}

// 0x44ad9e0 snapshots weights before updating any one of them.
// The caller rejects a signed sum overflow before committing this temporary.
fn rebalance(movement: &mut MoveState, user: Address, delta: i64, before: i64, seed: [u8; 12]) {
    let mut values = movement
        .entries
        .iter()
        .map(|(&key, v)| {
            (
                key,
                Value {
                    ratio: v.weight,
                    tail: [0; 40],
                },
            )
        })
        .collect();
    if continuation_after_normal_prepass(&mut values, user, before, delta, seed).is_err() {
        return;
    }
    for (key, v) in values {
        let entry = movement.entries.entry(key).or_insert(DepositorRecord {
            weight: 0.0,
            deposited_u64: 0,
            net_i64: 0,
            mid: seed,
            timestamp_aux: seed,
        });
        entry.weight = v.ratio;
    }
}

impl Admission<'_> {
    pub(crate) fn vault_request(
        &mut self,
        action: &ActionView<'_>,
        user: Address,
        ctx: &HandlerContext,
    ) -> Result<Step, DispatchError> {
        let (key, request) = if action.arm()?.index == 7 {
            if self.state.dexes.is_empty() {
                return Err(MissingDexRoot);
            }
            let name = action.text(0x18)?;
            let description =
                std::str::from_utf8(action.bounded_string(0x30, u64::from(u32::MAX))?)
                    .map_err(|_| DispatchError::InvalidText(0x30))?;
            let req = CreateVaultRequest {
                name: name.to_owned(),
                description: description.to_owned(),
                initial_usd: load(action.bytes, 0x48, 8)?,
                nonce: load(action.bytes, 0x50, 8)?,
                max_usdc_fee: match load(action.bytes, 8, 1)? {
                    0 => None,
                    1 => Some(load(action.bytes, 0x10, 8)?),
                    _ => return Err(DispatchError::InvalidRows),
                },
            };
            let key = caller_address(&user, &req).map_err(|err| match err {
                CallerReject::NameTooLong { .. } => Rejected(0x158),
                CallerReject::AmountTooLarge { value } => Overflow(value),
                CallerReject::Derivation(_) => DispatchError::InvalidText(0x30),
            })?;
            let tracker = &self.accounts.vaults;
            if let Some(row) = tracker.rows.get(&user) {
                return Err(Rejected(if row.mode == 2 { 0x81 } else { 0x18 }));
            }
            let ledger = self.accounts.weight_ledger.as_ref().ok_or(MissingDexRoot)?;
            if ledger.accounts.contains_key(&key)
                || tracker.other_dex_users.contains(&key)
                || self.accounts.rewards.spot.user_states.contains_key(&key)
            {
                return Err(Rejected(0x1e));
            }
            (key, Request::Create(req))
        } else {
            let deposit = load(action.bytes, 0x24, 1)?;
            if deposit > 1 {
                return Err(DispatchError::InvalidRows);
            }
            (
                address(action, 0x10)?,
                Request::Transfer {
                    amount: load(action.bytes, 8, 8)?,
                    deposit: deposit != 0,
                },
            )
        };
        if let Some(class) = self.accounts.windows.check(user, ctx)? {
            return Ok(Step::Prepare(Prepared {
                class,
                user,
                key,
                request,
            }));
        }
        self.vault_inner(user, key, request, ctx)
    }

    /// Resume just after 0x2a88af0 with its account changes supplied by
    /// the caller. The class-specific restoration remains with the caller.
    pub fn after_vault_preparation(
        &mut self,
        prepared: Prepared,
        ctx: &HandlerContext,
    ) -> Result<Step, DispatchError> {
        self.vault_inner(prepared.user, prepared.key, prepared.request, ctx)
    }

    fn vault_inner(
        &mut self,
        user: Address,
        key: Address,
        request: Request,
        ctx: &HandlerContext,
    ) -> Result<Step, DispatchError> {
        // 0x2c3d6bc and 0x2c3f5fc have common decrement exits. Saturating
        // both operations matters when +0x58 is already u64::MAX.
        let count = &mut self.accounts.outcomes.split_count;
        *count = count.saturating_add(1);
        let result = (|| {
            let tracker = &mut self.accounts.vaults;
            match request {
                Request::Create(request) => {
                    let ledger = self.accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
                    tracker.create(self.state, ledger, user, key, request, ctx)
                }
                Request::Transfer { amount, deposit } => {
                    let now = ctx.now.ok_or(MissingTime)?;
                    let child = tracker.admit_transfer(user, key, amount, deposit, now)?;
                    if self.state.dexes.is_empty() {
                        return Err(MissingDexRoot);
                    }
                    let ledger = self.accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
                    let row = &tracker.rows[&key];
                    if !deposit {
                        let pending = tracker.withdraw(ledger, user, key, amount, ctx)?;
                        if pending.shortfall(ledger)? != 0 || pending.close_ratio().is_some() {
                            return Ok(Step::Withdrawal(pending));
                        }
                        tracker.settle(self.state, ledger, pending)?;
                        return Ok(Step::Applied);
                    }
                    let price = tracker.price.ok_or(InvalidReference(0x4e0))?;
                    let movement = tracker.deposit(ledger, row, user, amount, now, false)?;
                    tracker.aggregate = movement.global_balance;
                    tracker.rows.get_mut(&key).unwrap().entries = movement.entries;
                    // R13 is negated at 0x2c40277 *before* conversion.
                    let value = converted(-(amount as i64), price);
                    record(self.state, key, -value, -value);
                    record(self.state, user, 0, value);
                    if child {
                        tracker.child_used = tracker.child_used.saturating_add(amount);
                    }
                    Ok(Step::Applied)
                }
            }
        })();
        *count = count.saturating_sub(1);
        result
    }
}

impl State {
    fn admit_transfer(
        &mut self,
        user: Address,
        key: Address,
        amount: u64,
        deposit: bool,
        now: Moment,
    ) -> Result<bool, DispatchError> {
        if let Some(last) = self.last_transfer {
            let (day, sec, ns) = last.parts();
            let ns = ns + 300_000_000;
            let sec = sec + ns / 1_000_000_000;
            let deadline = (day + (sec / 86400) as i32, sec % 86400, ns % 1_000_000_000);
            if now.parts() < deadline.min((95_745_399, 86_399, 999_999_999)) {
                return Err(Rejected(0x1f));
            }
        }
        self.last_transfer = Some(now);
        if amount >= LIMIT {
            return Err(Overflow(amount));
        }
        let mut child = false;
        if let Some(parent) = self.rows.get(&user) {
            if parent.mode != 2 || !parent.children.contains(&key) {
                return Err(Rejected(0x19));
            }
            if deposit {
                if self.child_limit.saturating_sub(self.child_used) < amount {
                    return Err(Rejected(0x20));
                }
                child = true;
            }
        }
        if self.rows.get(&key).ok_or(UnknownVault(key))?.closed {
            return Err(Rejected(8));
        }
        if deposit && amount < 5_000_000 {
            return Err(Rejected(0x2a));
        }
        Ok(child)
    }
}

#[test]
fn fee_routes_truncate_each_full_fee_share_and_continue_past_zero() {
    let mut state = State {
        fee_routes: Some(FeeRoutes {
            rates: vec![
                ([1; 20], 0.0625),
                ([2; 20], 0.5),
                ([3; 20], 0.625),
                ([4; 20], 0.25),
            ],
            remainder: [5; 20],
        }),
        ..State::default()
    };
    for (fee, expected) in [
        (11, [0, 5, 6, 2, -2]),
        (-11, [0, -5, -6, -2, 2]),
        (0, [0; 5]),
    ] {
        let mut ledger = Context {
            accounts: BTreeMap::new(),
            reserves: BTreeMap::new(),
            oracles: vec![],
            cap: 0,
        };
        // #115 0x447981f truncates even the first sub-unit product. The
        // back edge at 0x447985a still visits route four after 5 + 6.
        state.pay_fee(&mut ledger, fee, 1.0, false);
        let balances = [1, 2, 3, 4, 5].map(|id| ledger.accounts[&[id; 20]].base);
        assert_eq!(balances, expected, "fee {fee}");
    }
}

impl FeeRoutes {
    /// 0x4479590. Repeated recipients and zero transfers are significant.
    pub fn distribute(&self, fee: i64, mut credit: impl FnMut(Address, i64)) {
        let mut remaining = fee;
        for &(key, rate) in &self.rates {
            let value = vaults::finite_clamp_i64(fee as f64 * rate);
            remaining = remaining.saturating_sub(value);
            credit(key, value);
        }
        credit(self.remainder, remaining);
    }
}
