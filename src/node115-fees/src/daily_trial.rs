//! Daily trial overlay in #115 ELF VA 0x54c3d45..0x54c3ee8.
//! Dates here are native packed-date bits, compared as i32, not CE day counts.
//! Evidence: RE-004-i3913-fees-rebuild-daily-trial.
use crate::selection::{FeeState, StakeRow, TierTables, select_state, stake_discount};
use node115_assets::qtys::OverflowSink;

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
