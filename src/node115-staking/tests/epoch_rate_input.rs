//! #115 0x22ed900 -> 0x3c3f780 -> 0x422c320 -> 0x3c38360.
//! Fixed XMM0 bits come from the existing reward_rate_115 target vectors.
use node115_staking::snapshot::{
    history::{HistoryRows, StakeHistory},
    membership::{StakeRow, StakingView},
};
use node115_staking::{ActiveValidatorStake, DelegationState};
use std::collections::VecDeque;

fn row(stakes: &[u64]) -> StakeRow {
    let mut row = StakeRow {
        limit: Some(0),
        ..Default::default()
    };
    for (i, &current_stake) in stakes.iter().enumerate() {
        row.active.insert(
            [i as u8; 20],
            ActiveValidatorStake {
                current_stake,
                epoch_min_stake: 0,
            },
        );
    }
    row
}

fn rate(
    history: &StakeHistory<StakeRow>,
    clock: u64,
    tag: u32,
    key: u64,
    references: &HistoryRows<u64>,
) -> Option<u64> {
    StakingView {
        history,
        clock,
        delegations: &DelegationState::default(),
        live_limit: None,
    }
    .stage_reward_rate(tag, key, references, 60_000)
    .map(f64::to_bits)
}

#[test]
fn exact_reference_and_lagged_stake_use_separate_keys() {
    let history = StakeHistory {
        anchor: 10,
        rows: HistoryRows::Ring(
            [(10, row(&[1])), (1810, row(&[1, 2])), (1812, row(&[226]))].into(),
        ),
    };
    let pairs = [(10, 1), (20, 0), (25, 2), (u64::MAX, 1_000_000)];
    let mut wrapped = VecDeque::from([(0, 0), pairs[0], pairs[1], pairs[2]]);
    wrapped.pop_front();
    wrapped.push_back(pairs[3]);
    assert!(!wrapped.as_slices().1.is_empty());
    for refs in [HistoryRows::Ring(wrapped), HistoryRows::Tree(pairs.into())] {
        let at = |clock, key| rate(&history, clock, 1, key, &refs);
        // ratio_one, ratio_above_one and floor_above in reward_rate_115.
        assert_eq!(at(2009, 10), Some(0x3e5e64865b439cee));
        assert_eq!(at(2010, 25), Some(0x3e58d994c6a57bf0));
        assert_eq!(at(2011, 25), Some(0x3e58d994c6a57bf0));
        assert_eq!(at(2012, u64::MAX), Some(0x3eafe5eb01817316));
        for key in [0, 11, 20, 26, u64::MAX - 1] {
            assert_eq!(at(2009, key), Some(0));
        }
        for tag in [0, 2, 257, u32::MAX] {
            assert_eq!(rate(&history, 2009, tag, 10, &refs), Some(0));
        }
    }
}

#[test]
fn missing_epoch_precedes_disabled_rate_and_overflow() {
    let mut history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Tree([(1800, row(&[])), (1801, row(&[u64::MAX, 1]))].into()),
    };
    let refs = HistoryRows::Ring([(7, 1_000_000)].into());
    for tag in [0, 1] {
        assert_eq!(rate(&history, 1999, tag, 7, &refs), None);
        assert_eq!(rate(&history, 1999, tag, 8, &refs), None);
        assert_eq!(rate(&history, 2001, tag, 7, &refs), Some(0));
    }
    assert_eq!(rate(&history, 2000, 1, 7, &refs), Some(0x3eafe5f542c47d95));
    let empty = HistoryRows::Ring(VecDeque::new());
    assert_eq!(rate(&history, 2000, 1, 7, &empty), Some(0));
    history.rows = HistoryRows::Ring([(0, row(&[360_000]))].into());
    let view = StakingView {
        history: &history,
        clock: 2000,
        delegations: &DelegationState::default(),
        live_limit: None,
    };
    // Same reference and stake as period_one in reward_rate_115.
    assert_eq!(
        view.stage_reward_rate(1, 7, &refs, 1).map(f64::to_bits),
        Some(0x3d6b865438695e48)
    );
}
