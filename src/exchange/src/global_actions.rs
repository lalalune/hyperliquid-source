//! Selected branches of the #115 global action dispatcher at 0x28cd7a0.
//! RE-010-node115-exchange-global-actions ties the short names to both
//! jump tables. Fields with unknown business meaning retain their wire names.

use crate::{
    begin_block::{Bucket, GasAuction},
    global_vote::VoteError,
    orchestrator::Exchange,
    Address,
};
use action_dispatch::{accounts::decimal_f64, selection::DispatchError};
use action_wire::user::nested::global::{
    FKey, FValue, GlobalVote, UpperBb, UpperUu, VoteF, VoteFff, VoteKkk, VoteQqq,
};
use dex_registry::sweep::{Outcome, Sweep, SweepState};
use node115_assets::PerpAsset;
use node115_staking::SnapshotStore;
use std::{collections::BTreeSet, net::Ipv4Addr, num::NonZeroU64};

mod oracle_map;
mod quote_flags;
mod reference_oracle;
mod usdc_contract;
pub use usdc_contract::UsdcContractState;
pub use reference_oracle::ReferenceOracleSettings;

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
const MAX_SECONDS: u64 = 172_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnualPeriod {
    pub interval_ms: NonZeroU64,
    pub periods_per_year: u64,
}

impl AnnualPeriod {
    fn from_seconds(seconds: u64) -> Result<Self, GlobalActionError> {
        let millis = checked(seconds)?.min(MAX_SECONDS) * 1_000;
        let interval_ms = NonZeroU64::new(millis).ok_or(GlobalActionError::DivisionByZero)?;
        Ok(Self {
            interval_ms,
            periods_per_year: 31_536_000_000 / interval_ms,
        })
    }
}

/// Vote F also initializes the token at +0x30, unused by the restart step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployAuction {
    pub auction: GasAuction,
    pub token: u64,
}

impl DeployAuction {
    // #3912. Only commit the selected row after all enabling checks succeed.
    fn from_change(
        change: &FValue,
        special_token: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<Self>, GlobalActionError> {
        let FValue::E(params) = change else {
            return Ok(None);
        };
        if params.s.is_some_and(|s| s >= LIMIT) {
            // The native detail is the presence tag, even for u64::MAX.
            return Err(GlobalActionError::Rejected {
                status: 0x154,
                detail: Some(1),
            });
        }
        let seconds = checked(params.d.map_or(0, NonZeroU64::get))?;
        let token = special_token.ok_or_else(|| reject(0x10a))?;
        let multiplier = checked(params.i.map_or(2, NonZeroU64::get))?;
        let fallback = checked(params.m)?;
        let value = params.s.unwrap_or(fallback);
        if value < fallback {
            return Err(reject(0x155));
        }
        let interval_ms = NonZeroU64::new(seconds.min(MAX_SECONDS) * 1_000)
            .unwrap_or_else(|| NonZeroU64::new(111_600_000).unwrap());
        let bucket = Bucket {
            interval_ms,
            last_bucket: now_ms.max(31_536_000_000) / interval_ms.get(),
        };
        Ok(Some(Self {
            token,
            auction: GasAuction {
                amount: None,
                bucket,
                multiplier,
                value,
                fallback,
            },
        }))
    }
}

/// The UU vote updates owner +0x258..+0x28f and +0x2aa.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutcomeConstants {
    pub mti: u64,
    pub mdo: u64,
    pub mdod: u64,
    pub mnd: u64,
    pub mao: u64,
    pub mnao: u64,
    pub mnaq: u64,
    pub den: bool,
}

impl OutcomeConstants {
    fn apply(&mut self, change: &UpperUu) -> Result<(), GlobalActionError> {
        // Each successful store survives a later rejection. See #3912, 0x28d09de.
        for (field, update) in [
            (&mut self.mti, change.mti),
            (&mut self.mdo, change.mdo),
            (&mut self.mdod, change.mdod),
            (&mut self.mnd, change.mnd),
            (&mut self.mao, change.mao),
            (&mut self.mnao, change.mnao),
            (&mut self.mnaq, change.mnaq),
        ] {
            if let Some(value) = update {
                *field = checked(value)?;
            }
        }
        if let Some(value) = change.den {
            self.den = value;
        }
        Ok(())
    }
}

/// Owner fields written by the dispatcher. Default is a blank Rust state.
/// Outcome conversions and end-block fields have their own stores.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GlobalSettings {
    /// TWAP (kkk, pool) and trailing stop (mmm, items) controls.
    pub order_settings: SweepState,
    pub usdc: UsdcContractState,
    pub outcome_constants: OutcomeConstants,
    /// ww updates the extra set of quote tokens at owner +0x3b8.
    pub ww: BTreeSet<u64>,
    /// xx merges token flags into the set at owner +0x3d0.
    pub xx: BTreeSet<u64>,
    /// Register token, perp deployment, spot pair, in begin-block address order.
    pub deploy_auctions: [Option<DeployAuction>; 3],
    /// N updates each period independently at +0xdf8 and +0xf00.
    pub upper_n_s: Option<NonZeroU64>,
    pub upper_n_j: Option<NonZeroU64>,
    /// gg, indexed by i. The two period pairs start at +0x3370 and +0x3720.
    pub gg: [Option<AnnualPeriod>; 2],
    /// qqq uses a zero m word as the absent value at +0x660.
    pub qqq: Option<VoteQqq>,
    pub spot_disabled: bool,                    // +0x42ac
    pub upper_e: bool,                          // +0x3e8
    pub evm_enabled: bool,                      // +0x42ad
    pub ii: bool,                               // +0x37d9
    pub zz: bool,                               // +0xb98
    pub hip3_no_cross: bool,                    // +0x42ae
    pub dex_abstraction_enabled: bool,          // +0x42af
    pub upper_vv: bool,                         // +0x2a9
    pub tde: bool,                              // +0x39fc
    pub rrr: bool,                              // +0xa72
    pub b: u64,                                 // +0x948
    pub o: u64,                                 // +0x3f58
    pub kk: u64,                                // +0x780
    pub mm: u64,                                // +0x4128
    pub pmn: u64,                               // +0x4270
    pub aci: u64,                               // +0x39c8
    pub nnn: Option<u64>,                       // +0x2fc0
    pub upper_q: Option<u64>,                   // +0xd88
    pub upper_x: u64,                           // +0x1090
    pub upper_y: bool,                          // +0x10e4
    pub bb: Option<AnnualPeriod>,               // +0x1030
    pub cc: Option<Bucket>,                     // +0x1050
    pub allowed_liquidators: BTreeSet<Address>, // +0x41e8
    pub upper_d: BTreeSet<Address>,             // +0x930
    /// `c_staking` `+0x310`, `disabled_validators`. Only the home node check
    /// `0x4faca70` acts on it (RE-012-i3927-node-disabler-votes).
    pub disabled_validators: BTreeSet<Address>, // +0x1098
    /// `c_staking` `+0x328`, `disabled_node_ips`, read by the same check.
    pub disabled_node_ips: BTreeSet<Ipv4Addr>, // +0x10b0
    /// Bridge2 `oaw`: withdraw3 goes on while the latch at +0x37da is set.
    pub oaw: bool, // +0xd84
    /// Bridge2 `dvpd`: how many seconds a finished deposit waits for its statistics.
    pub dvpd: f64, // +0xd60
    /// Bridge2 `r`: its words `i`, which `withdraw3` leaves in the bridge, and `a`.
    pub bridge_reserve: Option<(u64, u64)>, // +0xba0
    /// `scheduled_freeze_height`. The block at this height is the last one.
    pub freeze_height: Option<u64>, // +0x10e8
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalActionError {
    Vote(VoteError),
    /// Return word and optional detail. Status 0x42 stores a byte at +2, 0x154 a qword at +8.
    Rejected {
        status: u16,
        detail: Option<u64>,
    },
    /// Static message with status 0xee at result +8/+16.
    Static(&'static str),
    /// Missing first token at spot_meta.rs:119 would panic.
    MissingTokenZero,
    /// The native unsigned division would fault. No return tag was observed.
    DivisionByZero,
    /// The main row lookup at 0x446b3f0 would fail its unwrap.
    MissingMain,
    /// No reconstructed branch for this selector.
    Unsupported,
}

impl GlobalActionError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Vote(error) => error.status(),
            Self::Rejected { status, .. } => Some(*status),
            Self::Static(_) => Some(0xee),
            Self::MissingTokenZero | Self::DivisionByZero | Self::MissingMain | Self::Unsupported => None,
        }
    }
}

fn reject(status: u16) -> GlobalActionError {
    GlobalActionError::Rejected {
        status,
        detail: None,
    }
}

/// #3912. The ww and xx arms first collect checked token rows at 0x28faf90.
/// Reserved keys are checked only after the entire collection succeeds.
fn check_token_flags(
    rows: &[(u64, bool)],
    token_count: u64,
    special_token: Option<u64>,
) -> Result<(), GlobalActionError> {
    if rows.len() > 10 {
        return Err(reject(0x158));
    }
    if let Some(&(token, _)) = rows.iter().find(|&&(key, _)| key >= token_count) {
        return Err(GlobalActionError::Rejected {
            status: 0xfa,
            detail: Some(token),
        });
    }
    if rows.iter().any(|&(key, _)| key == 0 || Some(key) == special_token) {
        return Err(reject(0xfa));
    }
    Ok(())
}

fn checked(value: u64) -> Result<u64, GlobalActionError> {
    if value >= LIMIT {
        Err(GlobalActionError::Rejected {
            status: 0x154,
            detail: Some(value),
        })
    } else {
        Ok(value)
    }
}

/// `G` at 0x28cf27a, then 0x2bee670: schedule the last height, at most 50,000
/// blocks ahead of `height`, that of the block in which the vote decides. A
/// height that is set can only be moved down.
pub fn schedule_freeze(scheduled: &mut Option<u64>, height: u64, freeze: u64) -> Result<(), GlobalActionError> {
    let refuse = |status, detail| Err(GlobalActionError::Rejected { status, detail: Some(detail) });
    checked(freeze)?;
    match *scheduled {
        Some(before) if freeze >= before => refuse(0x77, before),
        _ if !(height..=height.saturating_add(50_000)).contains(&freeze) => refuse(0x76, freeze),
        _ => {
            *scheduled = Some(freeze);
            Ok(())
        }
    }
}

/// 0x25d5950, then 0x421e630: a decimal of at most 100 bytes that is not negative.
fn seconds(text: &str) -> Result<f64, GlobalActionError> {
    if text.len() > crate::hard_policy::MAX_TEXT_LEN {
        return Err(reject(0x158));
    }
    match decimal_f64(text) {
        Ok(value) if value < 0.0 => Err(reject(0x154)),
        Ok(value) => Ok(value),
        Err(DispatchError::Rejected(status)) => Err(reject(status)),
        Err(other) => unreachable!("decimal_f64 returned {other:?}"),
    }
}

impl crate::end_block::EndBlockState {
    /// BB(i) at 0x28d4578 consumes the ordered vote and updates Exchange +0x3780.
    /// The return value counts saturating subtraction reports, as in end_block.
    pub fn subtract_held(
        &mut self,
        rows: &[(Address, u64)],
    ) -> Result<usize, GlobalActionError> {
        subtract_held(&mut self.held, rows)
    }
}

/// Apply a selected BB(i) to HyperEvm.put in either ledger representation.
pub fn subtract_held(
    balances: &mut std::collections::BTreeMap<Address, u64>,
    rows: &[(Address, u64)],
) -> Result<usize, GlobalActionError> {
    let mut staged = std::collections::BTreeMap::new();
    let mut previous = None;
    for &(address, amount) in rows {
        if amount >= LIMIT {
            // 0x28d5929 stores the preceding amount. At the first row
            // the register is unrelated to the amount and varies by build.
            return Err(GlobalActionError::Rejected {
                status: 0x154,
                detail: previous,
            });
        }
        staged.insert(address, amount);
        previous = Some(amount);
    }
    let mut reports = 0;
    for (address, amount) in staged {
        let held = balances.entry(address).or_default();
        reports += usize::from(*held < amount);
        *held = held.saturating_sub(amount);
    }
    Ok(reports)
}

/// Where a node keeps what the bridge votes change.
pub struct BridgeSwitches<'a> {
    /// `+0x37da` stops `withdraw3` unless `oaw` is set.
    pub latched: &'a mut bool,
    pub oaw: &'a mut bool,
    pub dvpd: &'a mut f64,
    pub reserve: &'a mut Option<(u64, u64)>,
}

impl BridgeSwitches<'_> {
    /// `ccc`, `fff`, `BB(L)` and `BB(o)`. `None` for every other action.
    pub fn apply(self, action: &GlobalVote<'_>) -> Option<Result<(), GlobalActionError>> {
        match *action {
            GlobalVote::ccc(ref vote) => return Some(seconds(vote.t).map(|delay| *self.dvpd = delay)),
            GlobalVote::fff(VoteFff::B) => *self.reserve = None,
            // 0x28d0d58: both words have the limit, and `i` is at most `a`.
            GlobalVote::fff(VoteFff::C(ref c)) => match checked(c.i).and_then(|i| Ok((i, checked(c.a)?))) {
                Ok((i, a)) if i > a => return Some(Err(reject(0x155))),
                Ok(pair) => *self.reserve = Some(pair),
                Err(error) => return Some(Err(error)),
            },
            GlobalVote::BB(UpperBb::UpperL(v)) => {
                *self.latched = v;
                *self.oaw &= v;
            }
            GlobalVote::BB(UpperBb::O(v)) => *self.oaw = v,
            _ => return None,
        }
        Some(Ok(()))
    }
}

/// `BTreeSet` insertion or removal, the whole effect of the arms for a named
/// address, a validator (`Z`, 0x28cea5c) and a node IP (`aa`, 0x28cebcf).
pub fn membership<T: Ord>(set: &mut BTreeSet<T>, item: T, present: bool) {
    if present {
        set.insert(item);
    } else {
        set.remove(&item);
    }
}

/// The most entries that the check 0x24a44b0 lets through.
const MAX_AT_CAP: usize = 10_000;

/// `l` (0x28cf7b7): all markets of Main that are at their open interest cap.
/// `assets` are the IDs of the wire. The first one in ascending order that is
/// no market of Main refuses the vote. `dex_assets` has the number of markets
/// of a DEX, and `is_spot` knows the assets of spot pairs. See
/// RE-010-i3919-cap-markets-vote.
pub fn markets_at_cap(
    assets: &[u32],
    dex_assets: impl Fn(u64) -> Option<usize>,
    is_spot: impl Fn(u32) -> bool,
) -> Result<BTreeSet<PerpAsset>, GlobalActionError> {
    // The field is a set in #115.
    let assets: BTreeSet<_> = assets.iter().copied().collect();
    if assets.len() > MAX_AT_CAP {
        return Err(reject(0x158));
    }
    let market = |asset| {
        // 0x46aac00. The word at +8 is only written for 0x64 and 0x65.
        let perp = u64::from(match asset {
            0..10_000 => asset,
            110_000..100_000_000 => asset - 100_000,
            _ if is_spot(asset) => return Err(reject(0x174)),
            _ => return Err(reject(0x195)),
        });
        let refuse = |status| GlobalActionError::Rejected {
            status,
            detail: Some(perp),
        };
        let (dex, local) = (perp / 10_000, perp % 10_000);
        if dex_assets(dex).is_none_or(|count| local >= count as u64) {
            return Err(refuse(0x64));
        }
        // 0x28cf9af: a created DEX has no stored set.
        if dex == 0 {
            Ok(PerpAsset(perp))
        } else {
            Err(refuse(0x65))
        }
    };
    assets.into_iter().map(market).collect()
}

impl Exchange {
    fn set_markets_at_cap(&mut self, assets: &[u32]) -> Result<(), GlobalActionError> {
        // The market of an indexed outcome needs the outcome store.
        let spot = &self.spot_orders;
        if !spot.token_outcomes.is_empty() && assets.iter().any(|&asset| asset >= 100_000_000) {
            return Err(GlobalActionError::Unsupported);
        }
        let pdi = |dex| dex_registry::registry::Pdi(dex as usize);
        let count = |dex| {
            let slot = self.dex_registry.get(pdi(dex)).ok()?;
            Some(slot.clearinghouse.perp_meta.universe.len())
        };
        let is_spot = |asset: u32| {
            let pair = (asset as usize).checked_sub(10_000);
            let pair = pair.and_then(|index| self.spot_meta.universe.get(index));
            pair.is_some_and(|pair| {
                !spot.classified.contains(&pair.base) && !spot.token_outcomes.contains_key(&pair.base)
            })
        };
        let markets = markets_at_cap(assets, count, is_spot)?;
        // An empty registry has no Main; 0x28cf9af is then not reached.
        if let Ok(main) = self.dex_registry.get_mut(pdi(0)) {
            main.clearinghouse.order_caps.at_cap = markets;
        }
        Ok(())
    }

    /// Admit a voter and apply a selected action. All errors from application,
    /// including Unsupported, occur after round removal. Use vote_global with
    /// a supplied handler for actions outside the reconstructed subset.
    pub fn vote_global_action<'a>(
        &mut self,
        chain: u8,
        snapshots: &SnapshotStore,
        caller: Address,
        action: &GlobalVote<'_>,
        token_name: impl FnMut(usize) -> &'a [u8],
    ) -> Result<bool, GlobalActionError> {
        if !self
            .select_global(chain, snapshots, caller, action)
            .map_err(GlobalActionError::Vote)?
        {
            return Ok(false);
        }
        self.apply_global(chain, action, token_name)?;
        Ok(true)
    }

    fn main_for_vote(
        &mut self,
    ) -> Result<&mut crate::orchestrator::PerpDexClearinghouse, GlobalActionError> {
        self.dex_registry
            .get_mut(dex_registry::registry::Pdi(0))
            .map(|slot| &mut slot.clearinghouse)
            .map_err(|_| GlobalActionError::MissingMain)
    }

    /// #3912. Apply a selected kkk or mmm vote. The t variant requires
    /// the caller's DEX sweep, even if the flag was already clear.
    /// Without a sweep handler this variant leaves the state untouched.
    pub fn apply_order_setting(
        &mut self,
        action: &GlobalVote<'_>,
        sweep: Option<&mut dyn FnMut(&mut Self, Sweep)>,
    ) -> Result<(), GlobalActionError> {
        let (tag, mode) = match action {
            GlobalVote::kkk(mode) => (124, mode),
            GlobalVote::mmm(mode) => (126, mode),
            _ => return Err(GlobalActionError::Unsupported),
        };
        let (selector, value) = match mode {
            VoteKkk::E => (0, 0),
            VoteKkk::N => (1, 0),
            VoteKkk::T if sweep.is_some() => (2, 0),
            VoteKkk::T => return Err(GlobalActionError::Unsupported),
            VoteKkk::M(value) => (3, *value),
        };
        // End the borrow of the controls before handing over the full state.
        let mut requested = None;
        let result = self.global_settings.order_settings.dispatch(
            tag, selector, value, |kind, _| requested = Some(kind),
        );
        match result {
            Some(Outcome::Rejected(word)) => Err(GlobalActionError::Rejected {
                status: 0x154,
                detail: Some(word),
            }),
            Some(Outcome::Applied) => {
                if let Some(kind) = requested {
                    sweep.expect("sweep checked before dispatch")(self, kind);
                }
                Ok(())
            }
            None => Err(GlobalActionError::Unsupported),
        }
    }

    /// Apply an already selected action at 0x28cd7a0. The spot metadata
    /// projection stores decimals only. Supply the name from the same row
    /// (+0x38/+0x40) on demand. ggg scans names from row zero for each
    /// requested token. The cc action uses the current block clock.
    pub fn apply_global<'a>(
        &mut self,
        chain: u8,
        action: &GlobalVote<'_>,
        mut token_name: impl FnMut(usize) -> &'a [u8],
    ) -> Result<(), GlobalActionError> {
        use GlobalVote as V;
        let settings = &mut self.global_settings;
        // The end of a block sets the same latch.
        let latched = &mut self.end_state.latched;
        let bridge = BridgeSwitches {
            latched,
            oaw: &mut settings.oaw,
            dvpd: &mut settings.dvpd,
            reserve: &mut settings.bridge_reserve,
        };
        if let Some(applied) = bridge.apply(action) {
            return applied;
        }
        match *action {
            // 0x28d455b clears both halves of the end-block comparison value.
            V::BB(UpperBb::B) => self.end_state.high_water = [0; 4],
            // A live comparison requires the two callbacks in release_held_usdc.
            V::BB(UpperBb::D) => {
                if self.needs_usdc_comparison() {
                    return Err(GlobalActionError::Unsupported);
                }
            }
            V::BB(UpperBb::I(ref rows)) => {
                self.end_state.subtract_held(rows)?;
            }
            V::BB(UpperBb::LowerL(ref vote)) => {
                return settings.usdc.apply(
                    vote.a,
                    self.spot_meta.tokens.len(),
                    self.end_state.special_token,
                    &mut node115_assets::NoopSpotCreditOverflowSink,
                );
            }
            V::F(VoteF(ref key, ref change)) => {
                let slot = match key {
                    FKey::H => 1,
                    FKey::R => 0,
                    FKey::S => 2,
                };
                settings.deploy_auctions[slot] = DeployAuction::from_change(
                    change,
                    self.end_state.special_token,
                    self.block_time_ms,
                )?;
            }
            // #3912. q and jj validate before lookup. m requires Main even on rejection.
            V::k(enabled) => self.main_for_vote()?.risk.adl_enabled = enabled,
            V::m(value) => {
                let main = self.main_for_vote()?;
                let remaining = checked(value)?;
                let cap = if chain == 3 {
                    1_000_000_000_000
                } else {
                    5_000_000_000_000
                };
                if remaining > cap {
                    return Err(reject(0x40));
                }
                main.risk.adl_shortfall_remaining = remaining;
            }
            V::n(ref rows) => {
                // 0x24a4a40 checks the original count. 0x27854b0 validates
                // every name and collects the map before either lookup result
                // is used. Repeated names keep their last value.
                if rows.len() > 10_000 {
                    return Err(reject(0x158));
                }
                let main = self.main_for_vote()?;
                let mut flags = std::collections::BTreeMap::new();
                for &(coin, enabled) in rows {
                    if coin.len() > crate::hard_policy::MAX_TEXT_LEN {
                        return Err(reject(0x158));
                    }
                    flags.insert(coin, enabled);
                }
                // 0x44d8a10 writes as it goes. A lookup error leaves earlier
                // edits in place, in the collected map's name order.
                for (coin, enabled) in flags {
                    let asset = main.perp_meta.asset_by_name(coin).map_err(|e| match e {
                        node115_assets::PerpNameLookupError::UnknownName(_) => reject(0x68),
                        node115_assets::PerpNameLookupError::IndexOverflow => {
                            GlobalActionError::Unsupported
                        }
                    })?;
                    membership(&mut main.hl_only_perps, asset, enabled);
                }
            }
            V::q(fee) => {
                let fee = checked(fee)?;
                self.main_for_vote()?.bridge2_withdraw_fee = fee;
            }
            V::jj(cap) => {
                if cap >= 51 {
                    return Err(GlobalActionError::Rejected {
                        status: 0x42,
                        detail: Some(u64::from(cap)),
                    });
                }
                self.main_for_vote()?.margin.max_cross_leverage = cap;
            }
            V::y(v) => settings.spot_disabled = v,
            V::E(v) => settings.upper_e = v,
            V::ee(v) => settings.evm_enabled = v,
            V::ii(v) => settings.ii = v,
            V::zz(v) => settings.zz = v,
            V::AA(v) => settings.hip3_no_cross = v,
            V::CC(v) => settings.dex_abstraction_enabled = v,
            V::KK(v) => self.outcome.flagged = v,
            V::ggg(ref rows) => self.apply_oracle_links(rows, token_name)?,
            V::iii(ref rows) => {
                let main = self.main_for_vote()?;
                oracle_map::apply(&main.perp_meta, &mut main.prices.pmpo, rows)?;
            }
            V::ppp(ref rows) => {
                let main = self.main_for_vote()?;
                oracle_map::apply(&main.perp_meta, &mut main.prices.pmep, rows)?;
            }
            V::TT(ref vote) => self.main_for_vote()?.apply_reference_settings(vote)?,
            V::UU(ref change) => settings.outcome_constants.apply(change)?,
            V::VV(v) => settings.upper_vv = v,
            V::jjj(v) => settings.tde = v,
            V::kkk(_) | V::mmm(_) => return self.apply_order_setting(action, None),
            V::rrr(v) => settings.rrr = v,
            V::sss(v) => self.end_state.wrap_sends = v,
            V::A((who, present)) => membership(&mut self.outcome.affected, who, present),
            V::C((who, present)) => membership(&mut settings.allowed_liquidators, who, present),
            V::D((who, present)) => membership(&mut settings.upper_d, who, present),
            V::Z((who, present)) => membership(&mut settings.disabled_validators, who, present),
            V::aa((ip, present)) => membership(&mut settings.disabled_node_ips, ip, present),
            V::l(ref assets) => self.set_markets_at_cap(assets)?,
            V::G(v) => schedule_freeze(&mut settings.freeze_height, self.height, v)?,
            V::b(0) => return Err(reject(0xa1)),
            V::b(v) => settings.b = checked(v)?,
            V::o(v) => settings.o = checked(v)?,
            V::kk(v) => settings.kk = checked(v)?,
            V::RR(v) => settings.pmn = checked(v)?,
            V::mm(v) => {
                if chain == 3 {
                    return Err(reject(0x91));
                }
                if !(100..=300_000).contains(&checked(v)?) {
                    return Err(reject(0x151));
                }
                settings.mm = v;
            }
            V::Q(v) => settings.upper_q = v.map(checked).transpose()?,
            V::nnn(v) => {
                // 0x28d1450 stores the option discriminant on rejection.
                if v.is_some_and(|n| n >= LIMIT) {
                    return Err(GlobalActionError::Rejected {
                        status: 0x154,
                        detail: Some(1),
                    });
                }
                settings.nnn = v;
            }
            V::ww(ref rows) => self.apply_quote_flags(rows)?,
            V::xx(ref rows) => {
                check_token_flags(
                    rows,
                    self.spot_meta.tokens.len() as u64,
                    self.end_state.special_token,
                )?;
                for &(token, present) in rows {
                    membership(&mut settings.xx, token, present);
                }
            }
            V::W(token) => {
                if token >= self.spot_meta.tokens.len() as u64 {
                    return Err(GlobalActionError::Rejected {
                        status: 0xfa,
                        detail: Some(token),
                    });
                }
                if self.end_state.special_token.is_none() && token_name(token as usize) == b"HYPE" {
                    self.end_state.special_token = Some(token);
                }
            }
            V::X(v) => {
                let amount = checked(v)?;
                if self.end_state.special_token.is_some() {
                    settings.upper_x = amount;
                }
            }
            V::Y(v) => {
                if settings.upper_x != 0 && settings.upper_q.is_some() {
                    settings.upper_y = v;
                }
            }
            V::N(ref periods) => {
                // The s store precedes validation of j, including the error exit.
                if let Some(s) = periods.s {
                    checked(s.get())?;
                    settings.upper_n_s = Some(s);
                }
                if let Some(j) = periods.j {
                    checked(j.get())?;
                    settings.upper_n_j = Some(j);
                }
            }
            V::bb(seconds) => settings.bb = Some(AnnualPeriod::from_seconds(seconds)?),
            V::gg(ref period) => {
                settings.gg[usize::from(period.i)] = Some(AnnualPeriod::from_seconds(period.s)?);
            }
            V::pp(scan_all) => {
                // Only +0x140 changes in the node. Keep the +0x110 set across mode changes.
                for index in 0..self.dex_registry.len() {
                    let slot = self
                        .dex_registry
                        .get_mut(dex_registry::registry::Pdi(index))
                        .expect("index within the clearinghouse vector");
                    let row = &mut slot.clearinghouse;
                    if scan_all {
                        if let Some(active) = row.funding.active_users.take() {
                            row.risk.active = active;
                        }
                    } else if row.funding.active_users.is_none() {
                        row.funding.active_users = Some(std::mem::take(&mut row.risk.active));
                    }
                }
            }
            V::qqq(ref pair) => {
                if let Some(value) = pair {
                    checked(value.n)?;
                    checked(value.m.get())?;
                }
                settings.qqq = pair.clone();
            }
            V::cc(seconds) => {
                if !(1..=MAX_SECONDS).contains(&checked(seconds)?) {
                    return Err(reject(0x153));
                }
                let interval_ms =
                    NonZeroU64::new(seconds * 1_000).expect("bounded positive seconds");
                settings.cc = Some(Bucket {
                    interval_ms,
                    last_bucket: self.block_time_ms / interval_ms,
                });
            }
            V::ooo(v) => {
                let divisor =
                    NonZeroU64::new(checked(v)?).ok_or(GlobalActionError::DivisionByZero)?;
                if 10_000 % divisor != 0 {
                    return Err(reject(0x155));
                }
                settings.aci = v;
            }
            _ => return Err(GlobalActionError::Unsupported),
        }
        Ok(())
    }
}
