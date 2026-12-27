//! FeeTracker state used across blocks. The checkpoint extension is local.
//! RE-004-i3913-node-fees and RE-012-i11361-user-fees-state.
use super::*;
use crate::user_fees::FeeTrial;
use chrono::{Datelike, NaiveDate};
use exchange::action_dispatch::fees::Parameters;
use node115_daycount_date::node115_date_from_ce_days;
use node115_fees::tiers::FeeSchedule as Schedule;
use node115_staking::jailing::JailingTime;
use std::num::NonZeroU32;

const EPOCH: i32 = JailingTime::EPOCH.major;

pub(super) fn packed_day(day: i32) -> Result<u32, String> {
    let ce = day.checked_add(EPOCH).ok_or("fee day overflow")?;
    let packed = node115_date_from_ce_days(ce);
    if packed == 0 {
        return Err("invalid fee date".into());
    }
    Ok(packed)
}

fn epoch_day(date: u32) -> Result<i32, String> {
    let parsed = NaiveDate::from_yo_opt(date as i32 >> 13, date >> 4 & 0x1ff).ok_or("invalid fee date")?;
    let day = parsed.num_days_from_ce() - EPOCH;
    if packed_day(day)? != date {
        return Err("invalid fee date flags".into());
    }
    Ok(day)
}

fn midnight(day: i32) -> Result<u64, String> {
    let day = u64::try_from(day).map_err(|_| "negative trial timestamp")?;
    day.checked_mul(86_400_000)
        .ok_or_else(|| "trial timestamp overflow".into())
}

pub(super) fn trial_reply(state: &FeeState) -> Result<Option<FeeTrial>, String> {
    let Some((end, rates)) = state.trial else {
        return Ok(None);
    };
    Ok(Some(FeeTrial {
        perp_cross_base_rate: rates[0],
        perp_add_base_rate: rates[1],
        spot_cross_base_rate: rates[2],
        spot_add_base_rate: rates[3],
        end_timestamp: midnight(epoch_day(end.get())?)?,
    }))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Activity {
    pub(super) double: bool,
    // The +0xc0 date is set by reassessment, not by StartFeeTrial.
    pub(super) last_trial: BTreeMap<Address, i32>,
}

impl Activity {
    pub(super) fn combine(&self, spot: (u64, u64), perp: (u64, u64)) -> (u64, u64) {
        selection::account_volume(
            &selection::AccountWindows {
                spot,
                perps: vec![perp],
            },
            self.double,
            &mut NoopOverflowSink,
        )
    }

    pub(super) fn next_trial(&self, user: &Address) -> Result<Option<u64>, String> {
        self.last_trial
            .get(user)
            .map(|day| midnight(day.checked_add(90).ok_or("trial date overflow")?))
            .transpose()
    }
}

impl FeeTiers {
    pub(crate) fn escrow(amount: u64, decimals: u8) -> Result<f64, String> {
        let scale = 10u64
            .checked_pow(decimals.into())
            .ok_or("invalid trial escrow decimals")?;
        Ok(amount as f64 / scale as f64)
    }

    pub(crate) fn install(&mut self, schedule: &Schedule) {
        self.spot_rates = [schedule.rates.spot_cross, schedule.rates.spot_add];
        self.referral_discount = schedule.referral_discount;
        self.vip = schedule
            .vip_tiers
            .iter()
            .map(|r| VipRow {
                rates: [r.cross, r.add, r.spot_cross, r.spot_add],
                ntl_cutoff: r.ntl_cutoff,
                staking_keep_frac_for_referrer: r.tail,
            })
            .collect();
        self.mm = schedule
            .mm_tiers
            .iter()
            .map(|r| MmRow {
                maker_fraction_cutoff: r.maker_fraction_cutoff,
                add: r.add,
            })
            .collect();
        self.stake = schedule
            .stake_discount_tiers
            .iter()
            .map(|r| StakeRow {
                bps_of_max_supply_staked: r.bps_of_max_supply_staked,
                discount: r.discount,
            })
            .collect();
        self.activity.double = schedule.weigh_spot_volume_double;
    }

    pub(crate) fn prepare(&self, fees: &mut Parameters) {
        fees.templates = self.vip.iter().map(|r| r.rates).collect();
        fees.alternatives = self.mm.iter().map(|r| [r.maker_fraction_cutoff, r.add]).collect();
        fees.last_trial = self
            .activity
            .last_trial
            .iter()
            .map(|(&user, &day)| (user, day + EPOCH))
            .collect();
    }

    /// 0x54c8283..0x54c82f9. Return the carry into token_fees_collected[0].
    pub(crate) fn settle(endings: Vec<(Address, bool)>, links: &mut crate::trades::ReferralLinks) -> u64 {
        let mut collected = 0u64;
        for (user, refund) in endings {
            let Some(cell) = links.fees.get_mut(&(user, 0)) else {
                continue;
            };
            let escrow = std::mem::take(&mut cell.protocol_fee);
            if refund {
                cell.credit = cell.credit.saturating_add(escrow);
            } else {
                collected = collected.saturating_add(escrow);
            }
        }
        collected
    }

    pub(super) fn encode_activity(&self, out: &mut Vec<u8>) {
        let a = &self.activity;
        put(out, a.double);
        put(out, a.last_trial.iter().map(|(&u, &d)| (u, d)).collect::<Vec<_>>());
        let trials = self
            .states
            .iter()
            .filter_map(|(&u, s)| s.trial.map(|(end, r)| (u, (end.get(), r.map(f64::to_bits)))));
        put(out, trials.collect::<Vec<_>>());
    }

    pub(super) fn decode_activity(&mut self, input: &mut &[u8]) -> Result<(), String> {
        let a = &mut self.activity;
        a.double = take(input)?;
        for (user, day) in take::<Vec<(Address, i32)>>(input)? {
            packed_day(day)?;
            if a.last_trial.insert(user, day).is_some() {
                return Err("duplicate trial date".into());
            }
        }
        for (user, (date, rates)) in take::<Vec<(Address, (u32, [u64; 8]))>>(input)? {
            epoch_day(date)?;
            let state = self.states.get_mut(&user).ok_or("trial without selected rates")?;
            if state.trial.is_some() {
                return Err("duplicate fee trial".into());
            }
            state.trial = Some((
                NonZeroU32::new(date).ok_or("zero trial date")?,
                rates.map(f64::from_bits),
            ));
        }
        Ok(())
    }
}

#[test]
fn fee_service_reader_matches_node115_and_checkpoint() {
    let base = [0.00045, 0.00015, 0.0007, 0.0004];
    let user = [7; 20];
    let today = 20_000;
    let mut tiers = FeeTiers {
        referral_discount: 0.04,
        ..Default::default()
    };
    let legacy = FeeTiers::encode(Some(&tiers));
    assert_eq!(legacy[0], 1);
    assert_eq!(FeeTiers::decode(&mut &legacy[..]).unwrap(), Some(tiers.clone()));
    tiers.days.entry(user).or_default().insert(today, (19, 7));
    tiers.total_days.insert(today, 26);
    let mut spot = SpotTrades::default();
    let packed = packed_day(today).unwrap();
    spot.days.insert((user, packed), (103, 1020));
    spot.totals.insert(packed, (2020, 35));
    let spot = SpotTrades::decode(&mut &spot.encode()[..]).unwrap();
    tiers.activity.last_trial.insert(user, today - 93);
    let rates = [0.0004, 0.0001, 0.0006, 0.0002];
    let words = [rates, base].concat().try_into().unwrap();
    tiers.states.insert(
        user,
        FeeState {
            rates,
            level: 0.0,
            factor: 1.0,
            trial: Some((NonZeroU32::new(packed_day(today + 14).unwrap()).unwrap(), words)),
        },
    );
    let mut replies = include_str!("../../../../research/work-items/RE-004-i3913-node-fees/reader.jsonl").lines();
    for double in [false, true] {
        tiers.activity.double = double;
        let mut encoded = FeeTiers::encode(Some(&tiers));
        assert_eq!(encoded[0], 2);
        let decoded = FeeTiers::decode(&mut &encoded[..]).unwrap().unwrap();
        assert_eq!(decoded, tiers);
        let mut reply = decoded.user_fees(base, &user, &[], today, &spot).unwrap();
        reply.fee_trial_escrow = FeeTiers::escrow(123_456, 8).unwrap();
        assert_eq!(reply.json(), replies.next().unwrap());
        encoded.pop();
        assert!(FeeTiers::decode(&mut &encoded[..]).is_err());
    }
    assert!(replies.next().is_none());
}

#[test]
fn fee_service_weight_change_revalues_child_spot_history() {
    let mut tiers = FeeTiers::default();
    let base = [0.0005, 0.0002, 0.0007, 0.0003];
    let vip = VipRow {
        rates: [0.0004, 0.0001, 0.0006, 0.0002],
        ntl_cutoff: 20_000_000,
        staking_keep_frac_for_referrer: 0.5,
    };
    tiers.vip.push(vip);
    let (owner, child) = ([148; 20], [151; 20]);
    let mut spot = SpotTrades::default();
    let date = packed_day(20_000).unwrap();
    spot.days.insert((child, date), (400, 600));
    spot.totals.insert(date, (1000, 1000));
    let users = [owner, child].into();
    for (day, double, expected) in [
        (20_000, true, base),
        (20_001, false, base),
        (20_001, true, vip.rates),
        (20_014, true, vip.rates),
        (20_015, true, base),
    ] {
        tiers.activity.double = double;
        tiers.select(base, &users, &SubAccounts::sample(), |_| 0.0, day, &spot).unwrap();
        for user in [owner, child] {
            assert_eq!(selection::current_state(base, &user, tiers.states.get(&user)).rates, expected);
        }
    }
}
