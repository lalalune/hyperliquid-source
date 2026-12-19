//! Daily trial overlay in #115 ELF VA 0x54c3d45..0x54c3ee8.
//! Dates here are native packed-date bits, compared as i32, not CE day counts.
//! Evidence: RE-004-i3913-fees-rebuild-daily-trial.
use crate::UserAddress;
use crate::selection::{FeeState, StakeRow, TierTables, select_state, stake_discount};
use node115_assets::qtys::OverflowSink;
use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialTransition {
    Absent,
    Retained,
    NoLongerBeneficial,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DailySelection {
    pub state: FeeState,
    pub transition: TrialTransition,
    /// Native emitted record +0x00 and +0x04. No downstream side effects implied.
    pub record_tag: u8,
    pub record_day: u32,
}

/// Overlay an old trial on newly selected (already stake-discounted) rates.
/// `selected.trial` is replaced. Level and factor remain the new selection's.
/// No benefit is tested before expiry; a beneficial trial lasts through its end date.
/// Retention keeps the original request but replaces the saved rates with today's
/// selected rates. NaN differences do not count as benefit. Equal minima choose
/// the trial operand, preserving its signed zero.
pub fn overlay_daily_trial(
    mut selected: FeeState,
    old: &FeeState,
    stake: &[StakeRow],
    today_packed: u32,
) -> DailySelection {
    selected.trial = None;
    let mut result = DailySelection {
        state: selected,
        transition: TrialTransition::Absent,
        record_tag: 2,
        record_day: 0,
    };
    let Some((end, words)) = old.trial else {
        return result;
    };
    let keep = 1.0 - stake_discount(stake, selected.level);
    let request = [words[0], words[1], words[2], words[3]];
    let adjusted = request.map(|rate| if rate > 0.0 { rate * keep } else { rate });
    // subpd/maxpd(+0)/cmpneqpd: ordered positive subtraction, not simply a>b.
    let beneficial = (0..4).any(|i| selected.rates[i] - adjusted[i] > 0.0);
    if !beneficial {
        result.transition = TrialTransition::NoLongerBeneficial;
        result.record_tag = 1;
        result.record_day = today_packed;
    } else if (today_packed as i32) > (end.get() as i32) {
        result.transition = TrialTransition::Expired;
        result.record_tag = 0;
        result.record_day = today_packed;
    } else {
        result.transition = TrialTransition::Retained;
        for i in 0..4 {
            let base = selected.rates[i];
            result.state.rates[i] = if adjusted[i].is_nan() || base < adjusted[i] {
                base
            } else {
                adjusted[i]
            };
        }
        let mut updated = words;
        updated[4..].copy_from_slice(&selected.rates);
        result.state.trial = Some((end, updated));
    }
    result
}

/// Date-aware daily selection, including the formerly refused active-trial path.
/// Staked level and aggregated windows remain caller-provided inputs as in select_state.
pub fn select_daily_state(
    tables: &TierTables<'_>,
    lanes: (u64, u64),
    exchange_lane0: u64,
    level: f64,
    old: &FeeState,
    today_packed: u32,
    sink: &mut impl OverflowSink,
) -> DailySelection {
    let mut without_trial = *old;
    without_trial.trial = None;
    let selected = select_state(tables, lanes, exchange_lane0, level, &without_trial, sink)
        .expect("trial-free input is accepted");
    overlay_daily_trial(selected, old, tables.stake, today_packed)
}

/// One 0x98-byte record returned by `0x54c2af0` (`0x54c40b6..0x54c4139` for a sub-account,
/// `0x54c4264..0x54c42e5` for the user): tag `+0`, day `+4`, state `+0x08..+0x80` and address
/// `+0x80`. Every record of one selection carries the user's tag and day. The trial words of a
/// record without a trial date are stale frame values in the target; this model leaves them out.
/// Evidence: RE-004-i3913-selection-trial-records.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DailyRecord {
    pub tag: u8,
    pub day: u32,
    pub state: FeeState,
    pub user: UserAddress,
}

#[allow(clippy::float_cmp)]
fn same_rates_level_factor(new: &FeeState, old: &FeeState) -> bool {
    // ucomisd/jne/jp and cmpeqpd: ordered equality, NaN never equal, -0.0 == +0.0.
    new.factor == old.factor && new.rates == old.rates && new.level == old.level
}

fn same_trial(new: &(NonZeroU32, [f64; 8]), old: &(NonZeroU32, [f64; 8])) -> bool {
    // cmpeqpd over the request (+0x30) and saved rates (+0x50), then the dates.
    new.1 == old.1 && new.0 == old.0
}

/// The records `0x54c2af0` emits for `selection` (the user's [`select_daily_state`] result):
/// first each sub-account, in list order, whose current state differs (`0x54c3f9a..0x54c407b`),
/// then the user (`0x54c4158..0x54c4238`). `current` is the state reader `0x3c18260`
/// (see [`crate::selection::current_state`]).
///
/// Both tests first compare factor, rates and level. With a trial date on both sides they compare
/// the trial words and dates. Otherwise a sub-account differs when either side has a trial date
/// (`or eax, r13d`), while the user differs only when its old state has one (`test ecx, ecx` at
/// `0x54c4236`). The user's new date is 0 or its own old date, so the two rules agree for it.
pub fn daily_records(
    selection: &DailySelection,
    user: UserAddress,
    subs: &[UserAddress],
    current: impl Fn(&UserAddress) -> FeeState,
) -> Vec<DailyRecord> {
    let new = &selection.state;
    let record = |address: UserAddress| DailyRecord {
        tag: selection.record_tag,
        day: selection.record_day,
        state: *new,
        user: address,
    };
    let mut records = Vec::new();
    for &sub in subs {
        let old = current(&sub);
        let differs = !same_rates_level_factor(new, &old)
            || match (&new.trial, &old.trial) {
                (Some(a), Some(b)) => !same_trial(a, b),
                (None, None) => false,
                _ => true,
            };
        if differs {
            records.push(record(sub));
        }
    }
    let old = current(&user);
    let differs = !same_rates_level_factor(new, &old)
        || match (&new.trial, &old.trial) {
            (Some(a), Some(b)) => !same_trial(a, b),
            (_, old_trial) => old_trial.is_some(),
        };
    if differs {
        records.push(record(user));
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selection::SelectionRefusal;
    use node115_assets::qtys::NoopOverflowSink;
    use std::num::NonZeroU32;

    #[test]
    fn daily_selection_recomputes_stake_then_retains_through_end_date() {
        let stake = [StakeRow {
            bps_of_max_supply_staked: 10.0,
            discount: 0.5,
        }];
        let tables = TierTables {
            base: [0.0004; 4],
            vip: &[],
            mm: &[],
            stake: &stake,
        };
        let old = FeeState {
            rates: [0.0003; 4],
            level: 0.0,
            factor: 0.25,
            trial: Some((
                NonZeroU32::new(100).unwrap(),
                [0.0002, 0.0002, 0.0002, 0.0002, 9., 8., 7., 6.],
            )),
        };
        assert_eq!(
            select_state(&tables, (0, 0), 0, 10., &old, &mut NoopOverflowSink),
            Err(SelectionRefusal::ActiveTrial)
        );
        let retained =
            select_daily_state(&tables, (0, 0), 0, 10., &old, 100, &mut NoopOverflowSink);
        assert_eq!(retained.transition, TrialTransition::Retained);
        assert_eq!(retained.state.rates, [0.0001; 4]);
        assert_eq!(&retained.state.trial.unwrap().1[4..], &[0.0002; 4]);
        assert_eq!(retained.state.factor, 1.0);
        assert_eq!(retained.state.level, 10.0);
        let expired = select_daily_state(&tables, (0, 0), 0, 10., &old, 101, &mut NoopOverflowSink);
        assert_eq!(expired.transition, TrialTransition::Expired);
        assert_eq!(expired.state.rates, [0.0002; 4]);
        assert_eq!(expired.state.trial, None);
        assert_eq!((expired.record_tag, expired.record_day), (0, 101));
    }
}
