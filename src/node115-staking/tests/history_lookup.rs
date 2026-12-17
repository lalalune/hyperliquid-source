use node115_staking::snapshot::history::{HistoryRows, StakeHistory};

#[test]
fn activation_includes_equal_key_and_skips_gaps() {
    let pairs = [(8, 1), (1810, 2), (1812, 3)];
    for rows in [
        HistoryRows::Tree(pairs.into()),
        HistoryRows::Ring(pairs.into()),
    ] {
        let h = StakeHistory { rows, anchor: 10 };
        for (clock, expected) in [
            (0, (8, 1)),
            (2009, (8, 1)),
            (2010, (1810, 2)),
            (2011, (1810, 2)),
            (2012, (1812, 3)),
        ] {
            assert_eq!(h.resolve(clock), Some((&expected.0, &expected.1)));
        }
    }
}

#[test]
fn saturated_transition_still_applies_floor() {
    let max = u64::MAX;
    let mut h = StakeHistory {
        rows: HistoryRows::Tree([(max - 200, 1), (max - 1, 2)].into()),
        anchor: max - 500,
    };
    assert_eq!(h.resolve(max - 1), None);
    assert_eq!(h.resolve(max), Some((&(max - 200), &1)));
    h.anchor = max - 1;
    assert_eq!(h.resolve(max), Some((&(max - 1), &2)));
}
