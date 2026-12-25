use node115_staking::snapshot::{history::*, membership::ExecutionSigners};
fn histories() -> ValidatorHistories {
    ValidatorHistories {
        jailed: StakeHistory {
            anchor: 3,
            rows: HistoryRows::Ring(Default::default()),
        },
        stakes: StakeHistory {
            anchor: 4,
            rows: HistoryRows::Ring(Default::default()),
        },
    }
}
fn batch(keys: impl Iterator<Item = u64>, marker: u8) -> ExecutionBatch {
    let mut out = ExecutionBatch {
        jailed: vec![],
        stakes: vec![],
    };
    for key in keys {
        out.jailed.push((key, [[marker; 20]].into()));
        out.stakes.push((
            key,
            ExecutionSigners {
                weights: [([marker; 20], key)].into(),
                members: [[marker.wrapping_add(1); 20]].into(),
            },
        ));
    }
    out
}
#[test]
fn first_value_survives_replay_and_anchor_lookup() {
    let mut h = histories();
    h.receive(batch((3..=5).rev(), 7));
    let mut update = batch((4..=6).rev(), 8);
    update.jailed[0].1.clear();
    update.stakes[0].1.weights.clear();
    h.receive(update);
    assert!(h.jailed.resolve(0).unwrap().1.contains(&[7; 20]));
    let (round, row) = h.stakes.resolve(0).unwrap();
    assert_eq!(*round, 4);
    assert_eq!(row.weights[&[7; 20]], 4);
    assert_eq!(row.members, [[8; 20]].into());
    assert!(h.jailed.resolve(2003).unwrap().1.is_empty());
    assert!(h.stakes.resolve(2004).unwrap().1.weights.is_empty());
}
#[test]
fn each_lane_trims_after_the_batch_even_without_input() {
    for n in [29, 30, 31, 63, 64, 65, 100] {
        let mut h = histories();
        let mut incoming = batch((0..n).rev(), 1);
        incoming.stakes.remove(0);
        h.receive(incoming);
        let HistoryRows::Ring(j) = &h.jailed.rows else {
            panic!()
        };
        let HistoryRows::Ring(s) = &h.stakes.rows else {
            panic!()
        };
        assert_eq!(
            j.iter().map(|r| r.0).collect::<Vec<_>>(),
            (n.saturating_sub(30)..n).collect::<Vec<_>>()
        );
        assert_eq!(
            s.iter().map(|r| r.0).collect::<Vec<_>>(),
            ((n - 1).saturating_sub(30)..n - 1).collect::<Vec<_>>()
        );
    }
    let mut h = histories();
    let rows = batch(0..70, 9);
    h.jailed.rows = HistoryRows::Tree(rows.jailed.into_iter().collect());
    h.stakes.rows = HistoryRows::Tree(rows.stakes.into_iter().collect());
    h.receive(batch(std::iter::empty(), 2));
    for first in [h.jailed.resolve(0).is_none(), h.stakes.resolve(0).is_none()] {
        assert!(first);
    }
    assert_eq!(h.jailed.latest_round(), Some(69));
    assert_eq!(h.stakes.latest_round(), Some(69));
}
