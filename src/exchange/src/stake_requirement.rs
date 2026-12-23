//! Binary-verified node #115 exchange stake-requirement engine (`l1/src/exchange/stake_requirement.rs`, `RE-010`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Static FDE provenance:
//! - `0x235a050..0x235a26e`: 4-variant `StakeRequirement` collector (`stake_requirement.rs:5:62`)
//! - `0x294ceb0..0x294cfbe`: per-variant count + optional `+1` + chain table multiply (`0x602d1c`, overflow -> `0xc5`)
//! - `0x2c58c70..0x2c59351`: 4-arm `StakeRequirement` counter (jump table `0x60aeec`, `stake_requirement.rs:64:30`)
//! - `0x292deb0..0x292dfee`: arm 0 HIP-3 perp DEX deployer counter (stride `0x510`, `hip3_disabled_state` at `+0x468`)
//! - `0x2c59360..0x2c59471`: 183-day (`0xf14280` sec) disabled cooldown check
//! - `0x420e470..0x420e75d`: arm 3 active outcome deployer validator (`"not an outcome deployer"` / `"not an active outcome deployer"`)
//! - `0x2c59480..0x2c5995b`: `check_stake_requirement` gate (`0x118`, `0x119` cap `0x77359400`, `0xc5`, `0x11a`, `0x1a2`)

use crate::{clock::ExchangeTime, orchestrator::Exchange, outcome::OutcomeDeployers, Address};
use action_dispatch::{accounts::AccountState, schedule_cancel::Volumes};
use dex_registry::{disabled_state_codec::DisabledState, schema::DexMetadata};
use node115_assets::{MetaError, SpotPairMeta, Token};
use node115_staking::SnapshotStore;
use std::collections::BTreeMap;

/// Chain index into the #115 `.rodata` stake-requirement table (`Exchange+0xb9a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Chain {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

/// Four-variant `StakeRequirement` enum matching jump table `0x60aeec` (`0x2c58c70`)
/// and chain-multiplier table `0x602d1c` (`0x294ceb0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StakeRequirement {
    /// Arm 0 (`0x2c58c9f` -> `0x292deb0`): HIP-3 perp DEX deployer (`0x457d00`: 500,000 HYPE on Mainnet).
    Hip3PerpDex = 0,
    /// Arm 1 (`0x2c58e0f`): spot quote token deployer (`0x457b00`: 200,000 HYPE on Mainnet).
    SpotQuoteToken = 1,
    /// Arm 2 (`0x2c58cee`): Aqav2 role membership at `Exchange+0x3968` (`0x457f00`: 500,000 HYPE on Mainnet).
    UserSetMembership = 2,
    /// Arm 3 (`0x2c58dcd` -> `0x420e470`): active outcome deployer (`0x457d00`: 500,000 HYPE on Mainnet).
    OutcomeDeployer = 3,
}

impl StakeRequirement {
    /// All four variants in exact #115 iteration order (`0..4`).
    pub const ALL: [Self; 4] = [
        Self::Hip3PerpDex,
        Self::SpotQuoteToken,
        Self::UserSetMembership,
        Self::OutcomeDeployer,
    ];
}

/// Exact #115 `.rodata` stake amounts (in `1e-8` HYPE wei) indexed by
/// `[StakeRequirement as usize][Chain as usize]` from offset table `0x602d1c`:
/// - `req[0]` (`0x457d00`): `[100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000]`
/// - `req[1]` (`0x457b00`): `[50_000, 20_000_000_000_000, 5_000_000_000, 20_000_000_000_000]`
/// - `req[2]` (`0x457f00`): `[200_000, 50_000_000_000_000, 10_000_000_000, 50_000_000_000_000]`
/// - `req[3]` (`0x457d00`): `[100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000]`
pub const STAKE_REQUIREMENT_TABLE: [[u64; 4]; 4] = [
    [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000],
    [
        50_000,
        20_000_000_000_000,
        5_000_000_000,
        20_000_000_000_000,
    ],
    [
        200_000,
        50_000_000_000_000,
        10_000_000_000,
        50_000_000_000_000,
    ],
    [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000],
];

/// Disabled cooldown duration in seconds (`movl $0xf14280, %edx` in `0x2c59392` and `0x2c591a6`):
/// `15_811_200` seconds = `183 * 86_400` seconds (183 days).
pub const STAKE_COOLDOWN_SECONDS: u64 = 0x00f1_4280;

/// The existing whole-second projection and the native three-word clock use
/// the same inclusive policy. Use [`ExchangeTime`] for subsecond comparisons.
pub trait StakeClock: Copy {
    fn past_cooldown(self, disabled: Self) -> bool;
}

impl StakeClock for u64 {
    fn past_cooldown(self, disabled: Self) -> bool {
        self > disabled.saturating_add(STAKE_COOLDOWN_SECONDS)
    }
}

impl ExchangeTime {
    pub fn cooldown_deadline(self) -> Self {
        self.deadline(std::time::Duration::from_secs(STAKE_COOLDOWN_SECONDS))
    }
}

impl StakeClock for ExchangeTime {
    fn past_cooldown(self, disabled: Self) -> bool {
        self > disabled.cooldown_deadline()
    }
}

/// Upper bound on the first volume lane across the user and subaccounts.
/// At 0x2c59672 equality is admitted.
pub const PRE_DEPLOY_ACCOUNT_CAP: u64 = 0x7735_9400;

/// Status tags emitted by `0x294ceb0` and `0x2c59480`.
pub const TAG_OK: u16 = 0x1a2;
pub const TAG_STAKE_MULTIPLY_OVERFLOW: u16 = 0xc5;
pub const TAG_DISALLOWED_ACCOUNT: u16 = 0x118;
pub const TAG_ACCOUNT_CAP_EXCEEDED: u16 = 0x119;
pub const TAG_INSUFFICIENT_STAKE: u16 = 0x11a;

/// HIP-3 disabled-state tag observed at `PerpDex+0x468` in `0x292deb0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Hip3StakeStateTag {
    /// Na.
    Active0 = 0,
    /// UserDisabled.
    DisabledPendingCooldown = 1,
    /// ValidatorDisabled still contributes one stake unit.
    Active2 = 2,
    /// The wire variant named m.
    Disabled = 3,
}

/// Perp DEX summary entry evaluated by arm 0 (`0x292deb0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hip3DexStakeEntry<T = u64> {
    pub is_hip3: bool,
    pub deployer: [u8; 20],
    pub state_tag: Hip3StakeStateTag,
    /// Legacy field name. For tag 1 the anchor is the DEX deployment time
    /// at +0x45c, identified by the state serializer at 0x449dc84.
    pub disabled_at_secs: Option<T>,
}

/// Spot quote token summary entry evaluated by arm 1 (`0x2c58e0f..0x2c592a2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotQuoteTokenStakeEntry<T = u64> {
    /// Whether to consult the timestamp. Only an explicit false flag bypasses it.
    pub is_disabled: bool,
    /// Optional disabled timestamp in `Exchange+0x358` map (same clock as the snapshot).
    pub disabled_at_secs: Option<T>,
}

/// Fields of a token record and the two optional map values keyed by its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotStakeToken<'a, T = u64> {
    pub name: &'a str,
    pub deployer: Option<crate::Address>,
    pub disabled: Option<bool>,
    pub disabled_at_secs: Option<T>,
}

/// Select distinct quote IDs in arm 1 of 0x2c58c70. The token slice uses the
/// same indexing as the spot universe. A missing row maps the bounds failure
/// at 0x37c19c0 to a metadata error.
pub fn spot_quote_stake_entries<T: Copy>(
    chain: Chain,
    user: crate::Address,
    universe: &[SpotPairMeta],
    tokens: &[SpotStakeToken<'_, T>],
    validators: &SnapshotStore,
) -> Result<BTreeMap<Token, SpotQuoteTokenStakeEntry<T>>, MetaError> {
    // The two scans at 0x22c09e7 and 0x22c0bba use the same epoch and user.
    let deployer = if user == [0; 20] || validators.is_active_validator(&user).is_ok() {
        None
    } else {
        Some(user)
    };
    let mut entries = BTreeMap::new();
    for &SpotPairMeta { quote, .. } in universe {
        if quote.0 == 0 || (chain == Chain::Testnet && quote.0 <= 0x56e) {
            continue;
        }
        let row = tokens
            .get(quote.0 as usize)
            .ok_or(MetaError::SpotTokenOutOfBounds {
                token: quote.0,
                len: tokens.len(),
            })?;
        if row.name == "USDT0" || row.deployer != deployer {
            continue;
        }
        entries.insert(
            quote,
            SpotQuoteTokenStakeEntry {
                is_disabled: row.disabled != Some(false),
                disabled_at_secs: row.disabled_at_secs,
            },
        );
    }
    Ok(entries)
}

/// User state snapshot evaluated by `0x2c58c70` and `0x2c59480`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserStakeSnapshot<T = u64> {
    pub user: [u8; 20],
    /// Whole seconds for the default projection or the full [`ExchangeTime`].
    pub now_secs: T,
    /// A nonzero staking link tag at 0x2c59569 blocks new deploys with 0x118.
    pub account_disallowed_for_deploy: bool,
    /// First return words from 0x2a8ae60 for the user, then each subaccount.
    pub account_and_sub_account_values: Vec<u64>,
    pub perp_dexs: Vec<Hip3DexStakeEntry<T>>,
    pub spot_quote_tokens: Vec<SpotQuoteTokenStakeEntry<T>>,
    /// The user has an Aqav2 role at owner +0x3968.
    pub in_special_user_set: bool,
    pub is_active_outcome_deployer: bool,
    /// Balance after pending withdrawals. A failed liquid plus delegated sum gives None.
    pub active_stake: Option<u64>,
}

fn disallowed(accounts: &AccountState, user: Address) -> bool {
    accounts
        .staking_links
        .get(&user)
        .is_some_and(|link| link.tag != 0)
}

fn scaled_volumes<'a>(
    volumes: &'a Volumes,
    user: Address,
    subaccounts: &'a [Address],
) -> impl Iterator<Item = u64> + 'a {
    std::iter::once(user)
        .chain(subaccounts.iter().copied())
        .map(|address| volumes.aggregate(address).scaled)
}

fn active_stake(accounts: &AccountState, user: Address) -> Option<u64> {
    let staking = &accounts.staking;
    let liquid = staking.user_balances.get(&user).copied().unwrap_or(0);
    // At 0x4221c83 a failed delegation sum contributes zero. Overflow
    // when adding that sum to liquid instead clears the result tag.
    let delegated = staking
        .user_delegations
        .get(&user)
        .and_then(|rows| {
            rows.values()
                .try_fold(0u64, |total, row| total.checked_add(row.amount))
        })
        .unwrap_or(0);
    let pending = staking.pending_withdrawals.get(&user).copied().unwrap_or(0);
    liquid
        .checked_add(delegated)
        .map(|sum| sum.saturating_sub(pending))
}

impl<T> UserStakeSnapshot<T> {
    /// Project the records read by 0x2c59480 from the same state as the
    /// account handlers. Subaccounts are visited in the supplied order.
    pub fn with_account_state(
        mut self,
        accounts: &AccountState,
        volumes: &Volumes,
        subaccounts: &[crate::Address],
    ) -> Self {
        self.account_disallowed_for_deploy = disallowed(accounts, self.user);
        self.account_and_sub_account_values =
            scaled_volumes(volumes, self.user, subaccounts).collect();
        self.active_stake = active_stake(accounts, self.user);
        self
    }

    /// Populate arm 1 from the spot pair universe and token records.
    pub fn with_spot_market(
        mut self,
        chain: Chain,
        universe: &[SpotPairMeta],
        tokens: &[SpotStakeToken<'_, T>],
        validators: &SnapshotStore,
    ) -> Result<Self, MetaError>
    where
        T: Copy,
    {
        self.spot_quote_tokens =
            spot_quote_stake_entries(chain, self.user, universe, tokens, validators)?
                .into_values()
                .collect();
        Ok(self)
    }

    /// Populate arm 3 from the registry. At 0x2c58ddf both refusal
    /// messages give zero units, even for an existing deployer.
    pub fn with_outcome_deployers(mut self, deployers: &crate::outcome::OutcomeDeployers) -> Self {
        self.is_active_outcome_deployer =
            crate::outcome::check_outcome_deployer(&self.user, deployers).is_ok();
        self
    }
}

/// Outcome of `check_stake_requirement` (`0x2c59480`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakeCheckOutcome {
    Ok {
        tag: u16,
        total_required: u64,
    },
    Rejected {
        tag: u16,
        total_required: Option<u64>,
    },
}

/// Return the exact #115 stake amount per unit for `(req, chain)`.
pub const fn stake_unit_amount(req: StakeRequirement, chain: Chain) -> u64 {
    STAKE_REQUIREMENT_TABLE[req as usize][chain as usize]
}

/// Arm 0 (`0x292deb0` + `0x2c59360`): count active HIP-3 perp DEXs requiring stake for `user`.
pub fn count_hip3_perp_dex_units<T: StakeClock>(
    user: [u8; 20],
    now_secs: T,
    is_override: bool,
    dexs: &[Hip3DexStakeEntry<T>],
) -> u64 {
    count_hip3(user, now_secs, is_override, dexs.iter().copied())
}

fn count_hip3<T: StakeClock>(
    user: Address,
    now_secs: T,
    is_override: bool,
    dexs: impl Iterator<Item = Hip3DexStakeEntry<T>>,
) -> u64 {
    let mut count = 0u64;
    for dex in dexs {
        if !dex.is_hip3 || dex.deployer != user {
            continue;
        }
        let contributes = match dex.state_tag {
            Hip3StakeStateTag::Disabled => false,
            Hip3StakeStateTag::DisabledPendingCooldown => {
                if is_override {
                    false
                } else {
                    match dex.disabled_at_secs {
                        // `0x2c59360`: returns true iff `now > deploy_time + 183d`; `xorb $1` inverts.
                        Some(ts) => !now_secs.past_cooldown(ts),
                        None => true,
                    }
                }
            }
            Hip3StakeStateTag::Active0 | Hip3StakeStateTag::Active2 => true,
        };
        if contributes {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Arm 1 (`0x2c58e0f..0x2c592a2`): count active spot quote tokens requiring stake.
pub fn count_spot_quote_token_units<T: StakeClock>(
    now_secs: T,
    tokens: &[SpotQuoteTokenStakeEntry<T>],
) -> u64 {
    count_quotes(now_secs, tokens.iter().copied())
}

fn count_quotes<T: StakeClock>(
    now_secs: T,
    tokens: impl Iterator<Item = SpotQuoteTokenStakeEntry<T>>,
) -> u64 {
    let mut count = 0u64;
    for tok in tokens {
        let contributes = if !tok.is_disabled {
            true
        } else {
            match tok.disabled_at_secs {
                // `0x2c59280..0x2c5929b`: `setle`/`setbe` contributes 1 iff `now <= disabled_at + 183d`.
                Some(ts) => !now_secs.past_cooldown(ts),
                None => true,
            }
        };
        if contributes {
            // Checked ADD at 0x2c58f53. At most one unit per slice element.
            count += 1;
        }
    }
    count
}

/// Count stake units for a single `StakeRequirement` variant (`0x2c58c70`).
pub fn count_requirement_units<T: StakeClock>(
    req: StakeRequirement,
    snapshot: &UserStakeSnapshot<T>,
    is_override: bool,
) -> u64 {
    match req {
        StakeRequirement::Hip3PerpDex => count_hip3_perp_dex_units(
            snapshot.user,
            snapshot.now_secs,
            is_override,
            &snapshot.perp_dexs,
        ),
        StakeRequirement::SpotQuoteToken => {
            count_spot_quote_token_units(snapshot.now_secs, &snapshot.spot_quote_tokens)
        }
        StakeRequirement::UserSetMembership => u64::from(snapshot.in_special_user_set),
        StakeRequirement::OutcomeDeployer => u64::from(snapshot.is_active_outcome_deployer),
    }
}

/// Compute total required stake across all 4 variants (`0x235a050` + `0x294ceb0` + caller sum).
///
/// Returns `Err(TAG_STAKE_MULTIPLY_OVERFLOW)` (`0xc5`) if any per-variant multiplication
/// overflows `u64`, matching `jo 0x294cf8c` in `0x294ceb0`.
pub fn compute_total_required_stake<T: StakeClock>(
    chain: Chain,
    snapshot: &UserStakeSnapshot<T>,
    additional: Option<StakeRequirement>,
    is_override: bool,
) -> Result<u64, u16> {
    stake_total_with_report(
        chain,
        additional,
        |req| count_requirement_units(req, snapshot, is_override),
        || {},
    )
}

/// Collect all four checked products before summing (0x235a050, 0x2c59704).
/// A multiplication failure suppresses the entire sum and its diagnostics.
/// The count callback corresponds to the four arms at 0x2c58c70.
pub fn stake_total_with_report(
    chain: Chain,
    additional: Option<StakeRequirement>,
    mut units: impl FnMut(StakeRequirement) -> u64,
    report: impl FnMut(),
) -> Result<u64, u16> {
    let mut amounts = [0; 4];
    for req in StakeRequirement::ALL {
        amounts[req as usize] = requirement_amount(chain, req, units(req), additional)?;
    }
    Ok(sum_amounts(amounts, report))
}

fn sum_amounts(amounts: [u64; 4], mut report: impl FnMut()) -> u64 {
    amounts.into_iter().fold(0u64, |sum, amount| {
        sum.checked_add(amount).unwrap_or_else(|| {
            // 0x2c59780 reports kind zero on each carry, even if a
            // preceding addition has already saturated the accumulator.
            report();
            u64::MAX
        })
    })
}

fn requirement_amount(
    chain: Chain,
    req: StakeRequirement,
    count: u64,
    additional: Option<StakeRequirement>,
) -> Result<u64, u16> {
    count
        .saturating_add(u64::from(additional == Some(req)))
        .checked_mul(stake_unit_amount(req, chain))
        .ok_or(TAG_STAKE_MULTIPLY_OVERFLOW)
}

fn refusal(tag: u16) -> StakeCheckOutcome {
    StakeCheckOutcome::Rejected {
        tag,
        total_required: None,
    }
}

fn pre_deploy_refusal(
    blocked: bool,
    volumes: impl Iterator<Item = u64>,
) -> Option<StakeCheckOutcome> {
    if blocked {
        return Some(refusal(TAG_DISALLOWED_ACCOUNT));
    }
    (volumes.fold(0u64, u64::saturating_add) > PRE_DEPLOY_ACCOUNT_CAP)
        .then(|| refusal(TAG_ACCOUNT_CAP_EXCEEDED))
}

fn compare_balance(balance: Option<u64>, total_required: u64) -> StakeCheckOutcome {
    // No staking record (`None`) is zero active stake, so a zero total
    // requirement (no counted deployments/memberships) is satisfied.
    match balance {
        Some(stake) if stake >= total_required => StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required,
        },
        None if total_required == 0 => StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required,
        },
        _ => StakeCheckOutcome::Rejected {
            tag: TAG_INSUFFICIENT_STAKE,
            total_required: Some(total_required),
        },
    }
}

/// Reconstructs `Exchange::check_stake_requirement` (`0x2c59480`).
pub fn check_stake_requirement<T: StakeClock>(
    chain: Chain,
    snapshot: &UserStakeSnapshot<T>,
    additional: Option<StakeRequirement>,
) -> StakeCheckOutcome {
    if additional.is_some() {
        if let Some(rejected) = pre_deploy_refusal(
            snapshot.account_disallowed_for_deploy,
            snapshot.account_and_sub_account_values.iter().copied(),
        ) {
            return rejected;
        }
    }
    match compute_total_required_stake(chain, snapshot, additional, false) {
        Ok(total) => compare_balance(snapshot.active_stake, total),
        Err(tag) => refusal(tag),
    }
}

/// Inputs outside the exchange's DEX registry and spot pair list. The caller
/// supplies the user's child keys and the token rows indexed by quote ID.
pub struct StakeInputs<'a> {
    pub now: ExchangeTime,
    pub chain: Chain,
    pub accounts: &'a AccountState,
    pub volumes: &'a Volumes,
    pub subaccounts: &'a [Address],
    pub tokens: &'a [SpotStakeToken<'a, ExchangeTime>],
    pub validators: &'a SnapshotStore,
    pub outcome_deployers: &'a OutcomeDeployers,
}

impl Exchange {
    /// Arm 0 uses the same 0x510-byte rows as the DEX registry serializer.
    pub fn hip3_stake_units(&self, user: Address, now: ExchangeTime, is_override: bool) -> u64 {
        let entries = self.dex_registry.iter().filter_map(|slot| {
            let DexMetadata::Hip3 { schema, state, .. } = &slot.metadata else {
                return None;
            };
            let state_tag = match state.disabled_state {
                DisabledState::Na => Hip3StakeStateTag::Active0,
                DisabledState::UserDisabled => Hip3StakeStateTag::DisabledPendingCooldown,
                DisabledState::ValidatorDisabled => Hip3StakeStateTag::Active2,
                DisabledState::M => Hip3StakeStateTag::Disabled,
            };
            Some(Hip3DexStakeEntry {
                is_hip3: true,
                deployer: schema.deployer,
                state_tag,
                disabled_at_secs: (state.disabled_state == DisabledState::UserDisabled)
                    .then(|| state.deploy_time.into()),
            })
        });
        count_hip3(user, now, is_override, entries)
    }

    /// HIP-3 action arm 3 uses 0x2c4fa30 on its flag-zero path. Project
    /// only the returned tag. A zero address succeeds without reading
    /// the markets or computing an amount.
    pub fn check_hip3_stake(
        &self,
        user: Address,
        inputs: &StakeInputs<'_>,
    ) -> Result<u16, MetaError> {
        if user == Address::default() {
            return Ok(TAG_OK);
        }
        match self.check_stake_requirement(user, None, inputs)? {
            StakeCheckOutcome::Ok { tag, .. } | StakeCheckOutcome::Rejected { tag, .. } => Ok(tag),
        }
    }

    /// Evaluate 0x2c59480 directly from records. Account refusals precede
    /// market reads. Only complete collection reaches the balance comparison.
    pub fn check_stake_requirement(
        &self,
        user: Address,
        additional: Option<StakeRequirement>,
        inputs: &StakeInputs<'_>,
    ) -> Result<StakeCheckOutcome, MetaError> {
        self.check_stake_requirement_with_report(user, additional, inputs, || {})
    }

    /// As in [`Self::check_stake_requirement`], exposing the addition
    /// diagnostics at 0x2c59780 before the active balance is read.
    pub fn check_stake_requirement_with_report(
        &self,
        user: Address,
        additional: Option<StakeRequirement>,
        inputs: &StakeInputs<'_>,
        report: impl FnMut(),
    ) -> Result<StakeCheckOutcome, MetaError> {
        if additional.is_some() {
            if let Some(rejected) = pre_deploy_refusal(
                disallowed(inputs.accounts, user),
                scaled_volumes(inputs.volumes, user, inputs.subaccounts),
            ) {
                return Ok(rejected);
            }
        }
        let mut amounts = [0; 4];
        for req in StakeRequirement::ALL {
            let count = match req {
                StakeRequirement::Hip3PerpDex => self.hip3_stake_units(user, inputs.now, false),
                StakeRequirement::SpotQuoteToken => {
                    let entries = spot_quote_stake_entries(
                        inputs.chain,
                        user,
                        &self.spot_meta.universe,
                        inputs.tokens,
                        inputs.validators,
                    )?;
                    count_quotes(inputs.now, entries.into_values())
                }
                StakeRequirement::UserSetMembership => {
                    u64::from(self.aqav2_roles.get(&user).is_some())
                }
                StakeRequirement::OutcomeDeployer => u64::from(
                    crate::outcome::check_outcome_deployer(&user, inputs.outcome_deployers).is_ok(),
                ),
            };
            match requirement_amount(inputs.chain, req, count, additional) {
                Ok(amount) => amounts[req as usize] = amount,
                Err(tag) => return Ok(refusal(tag)),
            }
        }
        let total = sum_amounts(amounts, report);
        Ok(compare_balance(active_stake(inputs.accounts, user), total))
    }
}
