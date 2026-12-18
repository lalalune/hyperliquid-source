#[test]
fn inclusive_history() {
    // Exercise equality at every possible split key, independent of B-tree shape.
    let exclusive = cfg!(exclusive);
    for n in [0_u64, 1, 11, 12, 144, 2048] {
        let mut history = StakeHistory {
            rows: HistoryRows::Tree((1..=n).map(|i| (i * 2, [i; 9])).collect()),
            anchor: 0,
        };
        for cutoff in 0..=2 * n + 1 {
            history.anchor = cutoff;
            let i = (cutoff.saturating_sub(u64::from(exclusive)) / 2).min(n);
            let found = lookup(&history, 0).map(|(k, v)| (*k, *v));
            assert_eq!(found, (i > 0).then_some((2 * i, [i; 9])));
        }
    }
    let history = StakeHistory {
        rows: HistoryRows::Tree(
            [0, 1800, u64::MAX - 1, u64::MAX]
                .map(|k| (k, [k; 9]))
                .into_iter()
                .collect(),
        ),
        anchor: 0,
    };
    assert_eq!(
        lookup(&history, 1999).map(|x| *x.0),
        (!exclusive).then_some(0)
    );
    assert_eq!(
        *lookup(&history, 2000).unwrap().0,
        if exclusive { 0 } else { 1800 }
    );
    let saturated = StakeHistory {
        anchor: u64::MAX,
        ..history
    };
    assert_eq!(
        *lookup(&saturated, u64::MAX).unwrap().0,
        u64::MAX - u64::from(exclusive)
    );
}
