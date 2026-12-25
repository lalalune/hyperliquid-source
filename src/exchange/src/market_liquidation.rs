//! The market liquidations in node #115's risk step for one DEX: `0x2bf58f1..0x2bf6d66` of
//! `0x2bf2ed0` with the choice of an order's size in `0x2bf8d70`, and the same part of the copies
//! `0x54cfa90` and `0x54d57b0`.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-market-liquidation`, which interprets the
//! target's bytes for this part and compares every field below. Names are inferred.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use clearinghouse::backstop_takeover::shortfalls;
use clearinghouse::margin_user_state::MarginRequirement;
use clearinghouse::oracle_close::{ClearinghouseFault, PerpClearinghouseState};

use crate::liquidation_step::{LiquidationCounts, Outcomes};
use crate::takeover_step::dex_address;
use crate::Address;

/// The least notional of which only a part is closed at first (`0x2bf8fd0`): 100,000 USDC.
pub const PARTIAL_FROM: u64 = 100_000_000_000;

/// The same on testnet (`0x2bf8fc6`).
pub const PARTIAL_FROM_TESTNET: u64 = 10_000_000_000;

/// That part, at `0x4592d8`.
pub const PARTIAL_SHARE: f64 = 0.2;

/// The time of an account that was never closed in part: 1970.
pub const NEVER: i128 = 0;

/// How `0x2a8a770` files an account, as far as this part looks at it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountMode {
    /// Every value of the byte `+0x3c` but the next two.
    #[default]
    Other,
    /// 3
    Three,
    /// 4
    Four,
}

/// What `0x2c38bc0` finds for an account that may also have borrow-lend positions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountCheck {
    Healthy,
    Recovered,
    AtRisk {
        /// Tokens in a list that may be missing.
        tokens: Option<Vec<u64>>,
        /// Borrow-lend is switched off, and the account goes into the set at `+0xb78`.
        refused: bool,
    },
}

/// One call of `0x23e3f40`, which makes the order at a price around the middle of the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiquidationOrder {
    pub user: Address,
    pub asset: u64,
    /// The position when its account was looked at.
    pub szi: i64,
    /// The part of it to close, with its sign.
    pub part: i64,
}

impl LiquidationOrder {
    /// By the sign of the part (`0x2bf9292`): a short of which nothing is left to buy sells 0.
    pub fn sells(&self) -> bool {
        self.part >= 0
    }

    pub fn size(&self) -> u64 {
        self.part.unsigned_abs()
    }
}

/// What the step reads and does not change.
pub struct MarketInput<'a> {
    /// [`DeleverageStep::left`](crate::risk_step::DeleverageStep::left).
    pub accounts: &'a BTreeSet<Address>,
    /// `+0x41e8`: the checkpoint's `allowed_liquidators`.
    pub allowed_liquidators: &'a BTreeSet<Address>,
    /// `+0x37e0`, in seconds. Without it every position is closed as a whole.
    pub cooldown: Option<f64>,
    /// `+0xb9a` is 2.
    pub testnet: bool,
    /// Bit 0 of `+0x7b9` and `+0x7b8`: accounts of mode 3 and 4 are treated like all others.
    pub unchecked: [bool; 2],
    /// Clearinghouse word `+0x58`.
    pub quote_token: u64,
    /// The quote token has a borrow-lend reserve (`+0x6c8`).
    pub quote_reserve: bool,
    /// `+0x60`, in nanoseconds since 1970.
    pub now: i128,
}

/// What the step changes besides the clearinghouse.
pub struct MarketState<'a> {
    /// `+0x68` of each account of the clearinghouse: when a position was last closed in part. An
    /// account that is not here has [`NEVER`].
    pub last_partial: &'a mut BTreeMap<Address, i128>,
    /// `+0x7bc`.
    pub borrow_lend: &'a mut bool,
    /// `+0xb78`
    pub refused: &'a mut BTreeSet<Address>,
    /// `+0xa78`
    pub total: &'a mut LiquidationCounts,
    /// `+0x9b0`
    pub by_account: &'a mut BTreeMap<Address, LiquidationCounts>,
}

impl MarketState<'_> {
    fn count(&mut self, user: &Address, counter: fn(&mut Outcomes) -> &mut u64) {
        let own = self.by_account.entry(*user).or_default();
        for counts in [&mut *self.total, own] {
            let count = counter(&mut counts.perps);
            *count = count.saturating_add(1);
        }
    }
}

/// The rest of the exchange, as far as the step uses it. Its callees see the step's state as it is then.
pub trait MarketHost {
    fn mode(&self, user: &Address) -> AccountMode;
    /// `0x2c38bc0`. `with_borrow_lend` is its argument in `ecx`.
    fn check(
        &mut self,
        ch: &mut PerpClearinghouseState,
        state: &mut MarketState<'_>,
        user: &Address,
        with_borrow_lend: bool,
    ) -> AccountCheck;
    /// `0x23e3f40`, and if it makes no error `0x276d4d0`; then the events are drained. Whether
    /// anything is filled makes no difference here.
    fn place(&mut self, ch: &mut PerpClearinghouseState, state: &mut MarketState<'_>, order: LiquidationOrder);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarketStop {
    State(ClearinghouseFault),
    /// Price times size above `i64::MAX - 1` for an order.
    Notional,
}

impl From<ClearinghouseFault> for MarketStop {
    fn from(fault: ClearinghouseFault) -> Self {
        Self::State(fault)
    }
}

/// `0x2bf58f1..0x2bf6d66`. The result is every account that was found below maintenance margin,
/// also those for which no order was made. The backstop of a named DEX looks at these.
///
/// All accounts are found before the first order. The positions of an account are read before its
/// own first order, so earlier orders matter for them and its own do not.
pub fn market_liquidations(
    ch: &mut PerpClearinghouseState,
    input: &MarketInput<'_>,
    state: &mut MarketState<'_>,
    host: &mut impl MarketHost,
    diags: &mut Vec<&'static str>,
) -> Result<BTreeSet<Address>, MarketStop> {
    let mut rows = Vec::new();
    for user in input.accounts {
        let found = shortfalls(ch, user, MarginRequirement::Maintenance, diags)?;
        rows.extend(found.into_iter().map(|isolated| (*user, isolated)));
    }
    let own = (!ch.is_main_dex).then(|| dex_address(ch.dex_id));
    let mut candidates = BTreeSet::new();
    let mut partly = BTreeSet::new();
    for (user, isolated) in rows {
        candidates.insert(user);
        if own == Some(user) || input.allowed_liquidators.contains(&user) {
            continue;
        }
        if let Some(asset) = isolated {
            if let Some(szi) = ch
                .accounts
                .get(&user)
                .and_then(|a| a.positions.get(&asset))
                .map(|p| p.szi)
            {
                close(ch, input, state, host, &mut partly, (user, asset, szi))?;
            }
            continue;
        }
        let mode = host.mode(&user);
        let checked = match mode {
            AccountMode::Other => false,
            AccountMode::Three => !input.unchecked[0],
            AccountMode::Four => !input.unchecked[1],
        };
        if checked {
            let with_borrow_lend = mode == AccountMode::Four && input.quote_reserve;
            let found = host.check(ch, state, &user, with_borrow_lend);
            record_check(input, state, &user, found, diags);
            // What the check says does not matter for the orders. The margin does.
            if !below_maintenance(ch, &user, diags)? {
                continue;
            }
            state.count(&user, |counts| &mut counts.planned);
        }
        let positions = ch
            .accounts
            .get(&user)
            .into_iter()
            .flat_map(|account| &account.positions);
        let positions: Vec<_> = positions
            .filter(|(_, p)| !p.is_isolated && p.szi != 0)
            .map(|(&asset, p)| (user, asset, p.szi))
            .collect();
        for position in positions {
            close(ch, input, state, host, &mut partly, position)?;
        }
        if checked && below_maintenance(ch, &user, diags)? {
            state.count(&user, |counts| &mut counts.remained);
        }
    }
    // Only now, so all positions of an account can be closed in part in the same step.
    state
        .last_partial
        .extend(partly.into_iter().map(|user| (user, input.now)));
    Ok(candidates)
}

/// `0x2bf60e9..0x2bf64d1`.
fn record_check(
    input: &MarketInput<'_>,
    state: &mut MarketState<'_>,
    user: &Address,
    found: AccountCheck,
    diags: &mut Vec<&'static str>,
) {
    match found {
        AccountCheck::Healthy => state.count(user, |counts| &mut counts.healthy),
        AccountCheck::Recovered => state.count(user, |counts| &mut counts.recovered),
        AccountCheck::AtRisk { tokens, refused } => {
            if refused {
                *state.borrow_lend = false;
                state.refused.insert(*user);
                // 0x2bf63c1: an alert, whether the account was in the set before or not.
                diags.push("borrow_lend_off");
            }
            if tokens.is_some_and(|tokens| tokens.contains(&input.quote_token)) {
                state.count(user, |counts| &mut counts.confirmed);
            } else {
                state.count(user, |counts| &mut counts.recovered);
            }
        }
    }
}

fn below_maintenance(
    ch: &PerpClearinghouseState,
    user: &Address,
    diags: &mut Vec<&'static str>,
) -> Result<bool, ClearinghouseFault> {
    Ok(ch.available_margin(
        ch.accounts.get(user),
        false,
        0,
        MarginRequirement::Maintenance,
        diags,
    )? < 0)
}

/// `0x2bf8d70`: a fifth of a large position, or all of it if the account had such an order less
/// than the cooldown ago.
fn close(
    ch: &mut PerpClearinghouseState,
    input: &MarketInput<'_>,
    state: &mut MarketState<'_>,
    host: &mut impl MarketHost,
    partly: &mut BTreeSet<Address>,
    (user, asset, szi): (Address, u64, i64),
) -> Result<(), MarketStop> {
    let mut part = szi;
    let last = state.last_partial.get(&user).copied().unwrap_or(NEVER);
    if input
        .cooldown
        .is_some_and(|seconds| last + cooldown_nanos(seconds) <= input.now)
    {
        let mark = ch.oracle_mark(asset)?;
        // The target multiplies the price's word as an unsigned number.
        let ntl = (mark as u64)
            .checked_mul(szi.unsigned_abs())
            .filter(|&ntl| ntl < i64::MAX as u64)
            .ok_or(MarketStop::Notional)?;
        if ntl
            >= if input.testnet {
                PARTIAL_FROM_TESTNET
            } else {
                PARTIAL_FROM
            }
        {
            partly.insert(user);
            part = (szi as f64 * PARTIAL_SHARE) as i64;
        }
    }
    host.place(
        ch,
        state,
        LiquidationOrder {
            user,
            asset,
            szi,
            part,
        },
    );
    Ok(())
}

/// `0x15ed960` and the cap at `0x2bf8dec`.
fn cooldown_nanos(seconds: f64) -> i128 {
    let duration = Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1e6).round();
        Duration::from_micros(if micros.is_finite() { micros as u64 } else { 0 })
    });
    duration.as_nanos().min(i64::MAX as u128) as i128
}
