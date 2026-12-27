//! Fee rates of users, which #115 selects once a day from volume and stake.
//!
//! `0x54c7b10` runs in the begin-block work and goes through all users. The
//! rules of one user (`0x54c2af0`) are those of `node115_fees::selection`. This
//! module stores the schedule, the daily volumes and the result, and says when
//! to select. Evidence: `research/work-items/RE-012-i11358-daily-fee-tiers`.
//!
//! The node keeps raw spot and perpetual days separately so changing the
//! schedule's weight also changes the effective history. See RE-004-i3913-node-fees.

mod activity;
use activity::{Activity, packed_day, trial_reply};
use node115_fees::daily_trial::select_daily_state;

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
use crate::spot_trades::SpotTrades;
use crate::user_fees::{DailyVolume, FeeSchedule, MmTier, StakingDiscount, UserFees, VipTier};

/// Stands for the largest supply of the native token on this chain (`0x54c378d`).
const TESTNET_SUPPLY: u64 = 100_000_000_000_000_000;

/// Schedule, user selections and daily history of the local fee tracker.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeeTiers {
    /// Fractions that the taker and the maker pay on a spot book.
    pub spot_rates: [f64; 2],
    pub vip: Vec<VipRow>,
    pub mm: Vec<MmRow>,
    pub stake: Vec<StakeRow>,
    /// The `referralDiscount` of the schedule (tracker +0x88, read at `0x2ed67f8`).
    /// Only a linked user below the volume cap gets it (`0x3c17390`).
    pub referral_discount: f64,
    /// Volume as a maker and as a taker by day, in units of 0.01 USD.
    days: BTreeMap<Address, BTreeMap<i32, (u64, u64)>>,
    /// The volume of all fills by day.
    total_days: BTreeMap<i32, u64>,
    states: BTreeMap<Address, FeeState>,
    activity: Activity,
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
    /// sub-account gets what its owner gets (`0x54c3f25`), and its volume counts
    /// toward the owner's window (`0x54c2af0`), as in `user_fees`.
    pub(crate) fn select(
        &mut self,
        base: [f64; 4],
        users: &BTreeSet<Address>,
        sub_accounts: &SubAccounts,
        level: impl Fn(&Address) -> f64,
        today: i32,
        spots: &SpotTrades,
    ) -> Result<Vec<(Address, bool)>, String> {
        let mut settlements = Vec::new();
        let packed = packed_day(today)?;
        let index = sub_accounts.addresses();
        let sink = &mut NoopOverflowSink;
        let first = today.checked_sub(WINDOW_DAYS as i32).ok_or("a day out of range")?;
        let total = self.total_days.range(first..today).fold(0, |sum: u64, (_, n)| sum.saturating_add(*n));
        let dates = (first..today).map(packed_day).collect::<Result<Vec<_>, _>>()?;
        let spot = dates.iter().filter_map(|date| spots.totals.get(date)).fold(0u64, |n, v| n.saturating_add(v.0));
        let total = selection::exchange_volume(spot, self.activity.double, &[total], sink);
        let mut map = FeeStateMap { base, states: std::mem::take(&mut self.states) };
        let tables = TierTables { base, vip: &self.vip, mm: &self.mm, stake: &self.stake };
        let none = BTreeMap::new();
        for user in users {
            if index.contains(user) {
                continue;
            }
            let subs = sub_accounts.addresses_of(user);
            let mut windows = Vec::with_capacity(subs.len() + 1);
            for who in std::iter::once(user).chain(&subs) {
                let rows = self.days.get(who).unwrap_or(&none);
                let lanes = selection::rolling_window(rows, today, WINDOW_DAYS, sink);
                let perp = lanes.map_err(|_| "a day out of range")?;
                let spot = dates.iter().filter_map(|&date| spots.days.get(&(*who, date)))
                    .fold((0u64, 0u64), |(a,b), &(x,y)| (a.saturating_add(x), b.saturating_add(y)));
                windows.push(self.activity.combine(spot, perp));
            }
            let lanes = selection::aggregate_accounts(&windows, sink);
            let chosen = select_daily_state(&tables, lanes, total, level(user), &map.current(user), packed, sink);
            for address in map.apply_user(*user, &subs, chosen.state) {
                // 0x54c8283..0x54c82f9. Tag two only writes the selected state.
                if chosen.record_tag != 2 {
                    self.activity.last_trial.insert(address, today);
                    settlements.push((address, chosen.record_tag == 1));
                }
            }
        }
        self.states = map.states;
        Ok(settlements)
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
            (*user, AccountSettings { rates: [a, b, c, d, state.level], extra: state.trial, factor: state.factor })
        };
        self.states.iter().map(row).collect()
    }

    /// The reverse of `settings`. Include new trials and inherited sub-account settings.
    pub(crate) fn set_settings(&mut self, settings: BTreeMap<Address, AccountSettings>) {
        let state = |(user, row): (Address, AccountSettings)| {
            let [a, b, c, d, level] = row.rates;
            (user, FeeState { rates: [a, b, c, d], level, trial: row.extra, factor: row.factor })
        };
        self.states = settings.into_iter().map(state).collect();
    }

    /// The `userFees` reply of `user` on day `today`, as the reader `0x297b000`
    /// fills it. `base` is the schedule at +0x68 of the fee state and `subs` the
    /// sub-accounts of `user`. Evidence: `RE-012-i11361-user-fees-state`.
    ///
    /// - `dailyUserVlm` (`0x237c590`, closure `0x2c81080`): the 15 days up to and
    ///   including `today`, oldest first. A row adds the maker and the taker
    ///   volume of `user` and of each sub-account, and the volume of all fills,
    ///   each divided by 100. Spot volume takes the schedule weight.
    /// - `feeSchedule` (`0x2ed6590`): the cutoff of a row divided by 10^6, and a
    ///   zero pair before the stake rows.
    /// - the rates and `activeStakingDiscount.bpsOfMaxSupply` come from the
    ///   state that the fees of a fill read (`0x3c18260`); the discount is that of
    ///   the last stake row at or below it (`0x297b540`).
    /// - The caller fills the active referral discount from the linked user
    ///   and fee-credit rows, and the staking link from the current exchange.
    pub(crate) fn user_fees(
        &self,
        base: [f64; 4],
        user: &Address,
        subs: &[Address],
        today: i32,
        spots: &SpotTrades,
    ) -> Result<UserFees, String> {
        let mut daily = Vec::with_capacity(15);
        for back in (0..=14).rev() {
            let day = today.checked_sub(back).ok_or("a day out of range")?;
            let packed = packed_day(day)?;
            let (mut add, mut cross) = (0u64, 0u64);
            for who in std::iter::once(user).chain(subs) {
                let perp = self.days.get(who).and_then(|days| days.get(&day)).copied().unwrap_or_default();
                let spot = spots.days.get(&(*who, packed)).copied().unwrap_or_default();
                let (maker, taker) = self.activity.combine(spot, perp);
                add = add.saturating_add(maker);
                cross = cross.saturating_add(taker);
            }
            let total = self.total_days.get(&day).copied().unwrap_or(0);
            let spot = spots.totals.get(&packed).map_or(0, |v| v.0);
            let total = selection::exchange_volume(spot, self.activity.double, &[total], &mut NoopOverflowSink);
            daily.push(DailyVolume {
                day,
                user_cross: cross as f64 / 100.0,
                user_add: add as f64 / 100.0,
                exchange: total as f64 / 100.0,
            });
        }
        let vip = |row: &VipRow| {
            let [cross, add, spot_cross, spot_add] = row.rates;
            VipTier { ntl_cutoff: row.ntl_cutoff as f64 / 1e6, cross, add, spot_cross, spot_add }
        };
        let stake = |row: &StakeRow| StakingDiscount {
            bps_of_max_supply: row.bps_of_max_supply_staked,
            discount: row.discount,
        };
        let fee_schedule = FeeSchedule {
            cross: base[0],
            add: base[1],
            spot_cross: base[2],
            spot_add: base[3],
            vip: self.vip.iter().map(vip).collect(),
            mm: self.mm.iter().map(|row| MmTier { maker_fraction_cutoff: row.maker_fraction_cutoff, add: row.add }).collect(),
            referral_discount: self.referral_discount,
            staking_discount_tiers: std::iter::once(StakingDiscount::default()).chain(self.stake.iter().map(stake)).collect(),
        };
        let state = selection::current_state(base, user, self.states.get(user));
        let trial = trial_reply(&state)?;
        let [user_cross_rate, user_add_rate, user_spot_cross_rate, user_spot_add_rate] = state.rates;
        Ok(UserFees {
            daily_user_vlm: daily,
            fee_schedule,
            user_cross_rate,
            user_add_rate,
            user_spot_cross_rate,
            user_spot_add_rate,
            active_referral_discount: 0.0,
            trial,
            fee_trial_escrow: 0.0,
            next_trial_available_timestamp: self.activity.next_trial(user)?,
            staking_link: None,
            active_staking_discount: StakingDiscount {
                bps_of_max_supply: state.level,
                discount: selection::stake_discount(&self.stake, state.level),
            },
        })
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(tiers: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        // Preserve the original tags and byte stream when the extension is empty.
        let extended = tiers.is_some_and(|t| t.activity != Activity::default() || t.states.values().any(|s| s.trial.is_some()));
        put(&mut out, if extended { 2u8 } else { u8::from(tiers.is_some()) });
        let Some(t) = tiers else {
            return out;
        };
        put(&mut out, t.spot_rates.map(f64::to_bits));
        put(&mut out, t.referral_discount.to_bits());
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
        if extended {
            t.encode_activity(&mut out);
        }
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        let extended = match take::<u8>(input)? {
            0 => return Ok(None),
            1 => false,
            2 => true,
            _ => return Err("unknown fee tracker version".into()),
        };
        let spot_rates = take::<[u64; 2]>(input)?.map(f64::from_bits);
        let referral_discount = f64::from_bits(take::<u64>(input)?);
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
        out.referral_discount = referral_discount;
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
        if extended {
            out.decode_activity(input)?;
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
            tiers.select(base, &[user, other].into(), &SubAccounts::default(), |_| 0.0, day, &SpotTrades::default()).unwrap();
            let expected = FeeState { rates: vip.rates, level: 0.0, trial: None, factor: 0.5 };
            assert_eq!(tiers.states.get(&user), selected.then_some(&expected), "{day}");
            assert!(!tiers.states.contains_key(&other));
        }
    }

    #[test]
    fn sub_account_volume_counts_toward_the_owner_tier() {
        let base = [0.5, 0.25, 0.0, 0.0];
        let vip = VipRow { rates: [0.125, 0.0625, 0.0, 0.0], ntl_cutoff: 70_000, staking_keep_frac_for_referrer: 0.5 };
        // `sample` gives owner 148 the sub-accounts 151 and 149.
        let (owner, sub) = ([148; 20], [151; 20]);
        let mut tiers = FeeTiers::new([0.0; 2], vec![vip], vec![], vec![]);
        // All of the qualifying volume sits on the sub-account.
        tiers.add_volume(sub, 100, 1, 0, 3);
        tiers.add_volume(sub, 100, 0, 0, 4);
        tiers.select(base, &[owner].into(), &SubAccounts::sample(), |_| 0.0, 101, &SpotTrades::default()).unwrap();
        let expected = FeeState { rates: vip.rates, level: 0.0, trial: None, factor: 0.5 };
        assert_eq!(tiers.states.get(&owner), Some(&expected));
        assert_eq!(tiers.states.get(&sub), Some(&expected));
    }

    const STATES: &str = include_str!("../../../research/work-items/RE-012-i11361-user-fees-state/states.tsv");

    fn bits(text: &str) -> f64 {
        f64::from_bits(u64::from_str_radix(text, 16).unwrap())
    }

    fn address(text: &str) -> Address {
        let mut out = [0; 20];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// The states that `verify.py` lays out for the #115 reader `0x297b000`, and
    /// the reply bodies that it and the selector `0x2f00c30` write for them.
    #[test]
    fn the_user_fees_reply_is_that_of_the_interpreted_reader() {
        let mut seen = 0;
        for row in STATES.lines().skip(1) {
            let cells: Vec<_> = row.split('\t').collect();
            let field = |key: &str| {
                let found = cells[1].split(';').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='));
                found.unwrap()
            };
            let rows = |key: &str| -> Vec<Vec<&str>> {
                let text = field(key);
                if text.is_empty() { vec![] } else { text.split('|').map(|r| r.split(',').collect()).collect() }
            };
            let base: Vec<f64> = field("base").split(',').map(bits).collect();
            let base = [base[0], base[1], base[2], base[3]];
            let vip = rows("vip").iter().map(|r| VipRow {
                rates: [bits(r[0]), bits(r[1]), bits(r[2]), bits(r[3])],
                ntl_cutoff: r[4].parse().unwrap(),
                staking_keep_frac_for_referrer: bits(r[5]),
            }).collect();
            let mm = rows("mm").iter().map(|r| MmRow { maker_fraction_cutoff: bits(r[0]), add: bits(r[1]) }).collect();
            let stake = rows("stake").iter().map(|r| StakeRow { bps_of_max_supply_staked: bits(r[0]), discount: bits(r[1]) }).collect();
            let mut tiers = FeeTiers::new([base[2], base[3]], vip, mm, stake);
            tiers.referral_discount = bits(field("referral"));
            for r in rows("vlm") {
                let lanes = (r[2].parse().unwrap(), r[3].parse().unwrap());
                tiers.days.entry(address(r[0])).or_default().insert(r[1].parse().unwrap(), lanes);
            }
            for r in rows("total") {
                tiers.total_days.insert(r[0].parse().unwrap(), r[1].parse().unwrap());
            }
            for r in rows("state") {
                let rates = [bits(r[1]), bits(r[2]), bits(r[3]), bits(r[4])];
                tiers.states.insert(address(r[0]), FeeState { rates, level: bits(r[5]), trial: None, factor: bits(r[6]) });
            }
            let subs: Vec<Address> = rows("subs").iter().map(|r| address(r[0])).collect();
            let reply = tiers.user_fees(base, &address(field("user")), &subs, field("today").parse().unwrap(), &SpotTrades::default());
            assert_eq!(cells[2], "200");
            assert_eq!(reply.unwrap().json(), cells[3], "{}", cells[0]);
            seen += 1;
        }
        assert_eq!(seen, 10);
    }

    #[test]
    fn maker_threshold_drops_exchange_volume_on_the_fifteenth_day() {
        let base = [0.00045, 0.00015, 0.0007, 0.0004];
        let mm = MmRow { maker_fraction_cutoff: 0.75, add: -0.00001 };
        let mut tiers = FeeTiers::new([base[2], base[3]], vec![], vec![mm], vec![]);
        let user = [1; 20];
        tiers.add_volume([2; 20], 86, 1, 0, 7);
        tiers.add_volume(user, 99, 1, 0, 11);
        // The maker keeps 11. The exchange total drops from 18 to 11,
        // so the truncated threshold falls from 13 to 8.
        for (day, expected) in [(100, base[1]), (101, mm.add)] {
            tiers.select(base, &[user].into(), &SubAccounts::default(), |_| 0.0, day, &SpotTrades::default()).unwrap();
            let reply = tiers.user_fees(base, &user, &[], day, &SpotTrades::default()).unwrap();
            assert_eq!(reply.user_add_rate, expected, "day {day}");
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
        tiers.select(base, &[user].into(), &SubAccounts::default(), |_| 2.0, 101, &SpotTrades::default()).unwrap();
        // The discount does not change what makers get.
        assert_eq!(tiers.settings()[&user].rates, [0.25, -0.125, 0.375, -0.125, 2.0]);
        // Half of 17 is cut to 8, and half of 18 is not.
        for (more, rates) in [(9, [0.5, -0.125, 0.75, -0.125, 0.0]), (1, [0.5, 0.25, 0.75, 0.0625, 0.0])] {
            tiers.add_volume([2; 20], 101, 1, 0, more);
            tiers.select(base, &[user].into(), &SubAccounts::default(), |_| 0.0, 102, &SpotTrades::default()).unwrap();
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
            referral_discount: 0.125,
            days: [([141; 20], [(-1, (142, 143)), (144, (0, 145))].into())].into(),
            total_days: [(144, 146)].into(),
            states: [([147; 20], state)].into(),
            activity: Activity::default(),
        }
    }
}

/// Use the same admission checks as the other signed L1 actions. The wire
/// fields are in add/cross order, the tracker rows in cross/add order.
pub(crate) fn start_trial(
    live: &mut crate::trades::Live,
    subs: &SubAccounts,
    user: Address,
    now_ms: u64,
    rates: [String; 4],
) -> Result<Result<(), u16>, String> {
    use action_dispatch::checks::{DexState, SpotState, TradingState};
    use action_dispatch::selection::{ActionView, DispatchError, HandlerContext, HandlerResult, SelectorState};
    let mut bytes = [0; 0x68];
    bytes[..8].copy_from_slice(&0xbdu64.to_le_bytes());
    let strings = [0x20usize, 8, 0x50, 0x38].into_iter().zip(&rates).map(|(offset, value)| {
        bytes[offset + 16..offset + 24].copy_from_slice(&(value.len() as u64).to_le_bytes());
        (offset, value.as_bytes())
    }).collect::<Vec<_>>();
    let action = ActionView { strings: &strings, ..ActionView::inline(&bytes) };
    let context = HandlerContext {
        now: Some(crate::sub_accounts::moment(now_ms).ok_or("trial time out of range")?),
        mode_b9a: live.mode,
        transfer_classes: [(user, 0)].into(),
        ..Default::default()
    };
    let state = TradingState {
        users: [(user, None)].into(),
        dexes: vec![DexState::default()],
        spot: SpotState { frozen: vec![None], ..Default::default() },
        ..Default::default()
    };
    let mut tracker = subs.lend(&[user]);
    let accounts = &mut live.accounts;
    std::mem::swap(&mut tracker.settings, &mut accounts.sub_accounts.settings);
    std::mem::swap(&mut tracker.default_rates, &mut accounts.sub_accounts.default_rates);
    std::mem::swap(&mut tracker, &mut accounts.sub_accounts);
    let result = crate::usd::handled(
        accounts, state, action, user, &SelectorState::default(), &context, |_, reply| match reply {
            HandlerResult::Success => Ok(()),
            _ => Err(DispatchError::InvalidRows),
        },
    );
    std::mem::swap(&mut tracker, &mut accounts.sub_accounts);
    accounts.sub_accounts.settings = tracker.settings;
    accounts.sub_accounts.default_rates = tracker.default_rates;
    crate::usd::tagged(result)
}
