//! Fee rates of users, which #115 selects once a day from volume and stake.
//!
//! `0x54c7b10` runs in the begin-block work and goes through all users. The
//! rules of one user (`0x54c2af0`) are those of `node115_fees::selection`. This
//! module stores the schedule, the daily volumes and the result, and says when
//! to select. Evidence: `research/work-items/RE-012-i11358-daily-fee-tiers`.
//!
//! The state has no records for what these parts of #115 read: trials of other
//! fees, linked staking users, and deployers whose stake does not count for a
//! discount. There are no trades on spot books either.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use exchange::action_dispatch::sub_accounts::AccountSettings;
use node115_assets::qtys::NoopOverflowSink;
use node115_fees::selection::{
    self, FeeState, FeeStateMap, MmRow, StakeRow, TierTables, VipRow, WINDOW_DAYS,
};
use node115_staking::delegation::StakingChain;

use crate::ledgers::{put, take};
use crate::sub_accounts::SubAccounts;

/// Stands for the largest supply of the native token on this chain (`0x54c378d`).
const TESTNET_SUPPLY: u64 = 100_000_000_000_000_000;

/// The schedule, and what #115 keeps for it. Nothing here changes the rows of
/// the schedule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeeTiers {
    /// Fractions that the taker and the maker pay on a spot book. No trade here
    /// reads them.
    pub spot_rates: [f64; 2],
    pub vip: Vec<VipRow>,
    pub mm: Vec<MmRow>,
    pub stake: Vec<StakeRow>,
    /// Volume as a maker and as a taker by day, in units of 0.01 USD.
    days: BTreeMap<Address, BTreeMap<i32, (u64, u64)>>,
    /// The volume of all fills by day.
    total_days: BTreeMap<i32, u64>,
    states: BTreeMap<Address, FeeState>,
}

type FeesOfUser = ((u64, u64), ((u64, u64), (u64, u64)));
type Day = (i32, (u64, u64));

/// Does a block select rates (`0x54c7c4c..0x54c7cce`)? The clock of the testnet
/// starts a new period with each minute of the day, and the others with each day.
pub(crate) fn is_due(chain: StakingChain, before_ms: u64, now_ms: u64) -> bool {
    let minute = |ms: u64| ms / 60_000 % (24 * 60);
    match chain {
        StakingChain::Testnet => minute(before_ms) != minute(now_ms),
        _ => day(before_ms) < day(now_ms),
    }
}

/// Days since 1970. Block times are checked before.
pub(crate) fn day(ms: u64) -> i32 {
    (ms / 86_400_000) as i32
}

/// Stake of a user in parts of 10,000 of the largest supply of the native token
/// (`0x54c3773..0x54c3b07`). `supply` is `None` without a native token.
pub(crate) fn stake_level(chain: StakingChain, delegated: u64, supply: Option<u64>) -> f64 {
    let supply = match chain {
        StakingChain::Testnet => supply.and(Some(TESTNET_SUPPLY)),
        _ => supply,
    };
    supply.map_or(0.0, |supply| selection::stake_level_bps(delegated, supply))
}

impl FeeTiers {
    pub fn new(spot_rates: [f64; 2], vip: Vec<VipRow>, mm: Vec<MmRow>, stake: Vec<StakeRow>) -> Self {
        Self { spot_rates, vip, mm, stake, ..Self::default() }
    }

    /// Select the rates of `users` for this day, whose own volume does not count.
    /// `base` has the rates of the schedule, and `level` is the [`stake_level`]. A
    /// sub-account gets what its owner gets (`0x54c3f25`). It has no volume here,
    /// because nothing trades for it.
    pub(crate) fn select(
        &mut self,
        base: [f64; 4],
        users: &BTreeSet<Address>,
        sub_accounts: &SubAccounts,
        level: impl Fn(&Address) -> f64,
        today: i32,
    ) -> Result<(), String> {
        let index = sub_accounts.addresses();
        let sink = &mut NoopOverflowSink;
        let first = today.checked_sub(WINDOW_DAYS as i32).ok_or("a day out of range")?;
        let total = self.total_days.range(first..today).fold(0, |sum: u64, (_, n)| sum.saturating_add(*n));
        let mut map = FeeStateMap { base, states: std::mem::take(&mut self.states) };
        let tables = TierTables { base, vip: &self.vip, mm: &self.mm, stake: &self.stake };
        let none = BTreeMap::new();
        for user in users {
            let rows = self.days.get(user).unwrap_or(&none);
            let lanes = selection::rolling_window(rows, today, WINDOW_DAYS, sink);
            let lanes = lanes.map_err(|_| "a day out of range")?;
            map.select_user(*user, &sub_accounts.addresses_of(user), &index, |old| {
                selection::select_state(&tables, lanes, total, level(user), old, sink)
            })
            .map_err(|refusal| format!("{refusal:?}"))?;
        }
        self.states = map.states;
        Ok(())
    }

    /// Add one side of a fill (`0x44896f0`). The volume of all fills grows with
    /// the second side.
    pub(crate) fn add_volume(&mut self, user: Address, today: i32, side: u8, taker_side: u8, amount: u64) {
        let row = self.days.entry(user).or_default().entry(today).or_default();
        let lane = if selection::credited_lane(side, taker_side) == 0 { &mut row.0 } else { &mut row.1 };
        *lane = lane.saturating_add(amount);
        if side == 1 {
            let total = self.total_days.entry(today).or_default();
            *total = total.saturating_add(amount);
        }
    }

    /// The selected rates, in the form that the fee of a fill reads.
    pub(crate) fn settings(&self) -> BTreeMap<Address, AccountSettings> {
        let row = |(user, state): (&Address, &FeeState)| {
            let [a, b, c, d] = state.rates;
            (*user, AccountSettings { rates: [a, b, c, d, state.level], extra: None, factor: state.factor })
        };
        self.states.iter().map(row).collect()
    }

    /// The reverse of `settings`. A block changes them only for new sub-accounts.
    pub(crate) fn set_settings(&mut self, settings: BTreeMap<Address, AccountSettings>) {
        let state = |(user, row): (Address, AccountSettings)| {
            let [a, b, c, d, level] = row.rates;
            (user, FeeState { rates: [a, b, c, d], level, trial: None, factor: row.factor })
        };
        self.states = settings.into_iter().map(state).collect();
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(tiers: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, tiers.is_some());
        let Some(t) = tiers else {
            return out;
        };
        put(&mut out, t.spot_rates.map(f64::to_bits));
        let vip = |r: &VipRow| (r.rates.map(f64::to_bits), (r.ntl_cutoff, r.staking_keep_frac_for_referrer.to_bits()));
        put(&mut out, t.vip.iter().map(vip).collect::<Vec<_>>());
        let pair = |a: f64, b: f64| (a.to_bits(), b.to_bits());
        put(&mut out, t.mm.iter().map(|r| pair(r.maker_fraction_cutoff, r.add)).collect::<Vec<_>>());
        put(&mut out, t.stake.iter().map(|r| pair(r.bps_of_max_supply_staked, r.discount)).collect::<Vec<_>>());
        let days = t.days.iter().map(|(user, days)| (*user, days.iter().map(|(day, lanes)| (*day, *lanes)).collect()));
        put(&mut out, days.collect::<Vec<(Address, Vec<Day>)>>());
        put(&mut out, t.total_days.iter().map(|(day, n)| (*day, *n)).collect::<Vec<_>>());
        let states = t.states.iter().map(|(user, s)| {
            let [a, b, c, d] = s.rates;
            (*user, (pair(a, b), (pair(c, d), pair(s.level, s.factor))))
        });
        put(&mut out, states.collect::<Vec<(Address, FeesOfUser)>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let spot_rates = take::<[u64; 2]>(input)?.map(f64::from_bits);
        let vip = take::<Vec<([u64; 4], (u64, u64))>>(input)?.into_iter().map(|(rates, (ntl_cutoff, keep))| VipRow {
            rates: rates.map(f64::from_bits),
            ntl_cutoff,
            staking_keep_frac_for_referrer: f64::from_bits(keep),
        });
        let mut pairs = || take::<Vec<(u64, u64)>>(input);
        let mm = pairs()?.into_iter().map(|(cutoff, add)| MmRow {
            maker_fraction_cutoff: f64::from_bits(cutoff),
            add: f64::from_bits(add),
        });
        let stake = pairs()?.into_iter().map(|(level, discount)| StakeRow {
            bps_of_max_supply_staked: f64::from_bits(level),
            discount: f64::from_bits(discount),
        });
        let mut out = Self::new(spot_rates, vip.collect(), mm.collect(), stake.collect());
        for (user, days) in take::<Vec<(Address, Vec<Day>)>>(input)? {
            if days.is_empty() {
                return Err("a user without days of volume".into());
            }
            out.days.insert(user, days.into_iter().collect());
        }
        out.total_days = take::<Vec<(i32, u64)>>(input)?.into_iter().collect();
        for (user, ((a, b), ((c, d), (level, factor)))) in take::<Vec<(Address, FeesOfUser)>>(input)? {
            let rates = [a, b, c, d].map(f64::from_bits);
            let state = FeeState { rates, level: f64::from_bits(level), trial: None, factor: f64::from_bits(factor) };
            out.states.insert(user, state);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../../research/work-items/RE-012-i11358-daily-fee-tiers/vectors.tsv");

    fn chain(code: &str) -> StakingChain {
        use StakingChain::*;
        [Local, Sandbox, Testnet, Mainnet][code.parse::<usize>().unwrap()]
    }

    #[test]
    fn the_interpreted_target_selects_at_the_same_times() {
        let mut seen = 0;
        for row in VECTORS.lines().filter(|row| row.starts_with("gate")) {
            let cells: Vec<_> = row.split('\t').collect();
            let ms = |at: usize| (cells[at].parse::<u64>().unwrap() * 86_400 + cells[at + 1].parse::<u64>().unwrap()) * 1000;
            assert_eq!(is_due(chain(cells[1]), ms(2), ms(4) + 999), cells[6] == "1", "{row}");
            seen += 1;
        }
        assert_eq!(seen, 36);
    }

    #[test]
    fn the_interpreted_target_has_the_same_stake_levels() {
        let mut seen = 0;
        for row in VECTORS.lines().filter(|row| row.starts_with("level")) {
            let cells: Vec<_> = row.split('\t').collect();
            let level = stake_level(chain(cells[1]), cells[2].parse().unwrap(), cells[3].parse().ok());
            assert_eq!(format!("{:016x}", level.to_bits()), cells[4], "{row}");
            seen += 1;
        }
        assert_eq!(seen, 10);
    }

    #[test]
    fn the_window_is_the_fourteen_days_before_this_one() {
        let base = [0.5, 0.25, 0.0, 0.0];
        let vip = VipRow { rates: [0.125, 0.0625, 0.0, 0.0], ntl_cutoff: 70_000, staking_keep_frac_for_referrer: 0.5 };
        let (user, other) = ([1; 20], [2; 20]);
        for (day, selected) in [(100, false), (101, true), (114, true), (115, false)] {
            let mut tiers = FeeTiers::new([0.0; 2], vec![vip], vec![], vec![]);
            // The sale of a maker and the purchase of a taker.
            tiers.add_volume(user, 100, 1, 0, 3);
            tiers.add_volume(user, 100, 0, 0, 4);
            assert_eq!((tiers.days[&user][&100], tiers.total_days[&100]), ((3, 4), 3));
            tiers.select(base, &[user, other].into(), &SubAccounts::default(), |_| 0.0, day).unwrap();
            let expected = FeeState { rates: vip.rates, level: 0.0, trial: None, factor: 0.5 };
            assert_eq!(tiers.states.get(&user), selected.then_some(&expected), "{day}");
            assert!(!tiers.states.contains_key(&other));
        }
    }

    #[test]
    fn rates_that_no_longer_apply_go_back_to_the_schedule() {
        let base = [0.5, 0.25, 0.75, 0.0625];
        let mm = MmRow { maker_fraction_cutoff: 0.5, add: -0.125 };
        let user = [1; 20];
        let stake = StakeRow { bps_of_max_supply_staked: 2.0, discount: 0.5 };
        let mut tiers = FeeTiers::new([0.75, 0.0625], vec![], vec![mm], vec![stake]);
        tiers.add_volume(user, 100, 1, 0, 8);
        tiers.select(base, &[user].into(), &SubAccounts::default(), |_| 2.0, 101).unwrap();
        // The discount does not change what makers get.
        assert_eq!(tiers.settings()[&user].rates, [0.25, -0.125, 0.375, -0.125, 2.0]);
        // Half of 17 is cut to 8, and half of 18 is not.
        for (more, rates) in [(9, [0.5, -0.125, 0.75, -0.125, 0.0]), (1, [0.5, 0.25, 0.75, 0.0625, 0.0])] {
            tiers.add_volume([2; 20], 101, 1, 0, more);
            tiers.select(base, &[user].into(), &SubAccounts::default(), |_| 0.0, 102).unwrap();
            assert_eq!(tiers.settings()[&user].rates, rates);
        }
    }
}

#[cfg(test)]
impl FeeTiers {
    pub(crate) fn sample() -> Self {
        let row = VipRow { rates: [0.5, 0.25, 0.75, 0.125], ntl_cutoff: 140, staking_keep_frac_for_referrer: 0.375 };
        let state = FeeState { rates: row.rates, level: 1.5, trial: None, factor: 0.375 };
        Self {
            spot_rates: [0.0625, -1.0],
            vip: vec![row],
            mm: vec![MmRow { maker_fraction_cutoff: 0.005, add: -0.5 }],
            stake: vec![StakeRow { bps_of_max_supply_staked: 1.0, discount: 0.1 }],
            days: [([141; 20], [(-1, (142, 143)), (144, (0, 145))].into())].into(),
            total_days: [(144, 146)].into(),
            states: [([147; 20], state)].into(),
        }
    }
}
