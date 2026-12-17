use node115_digest_reference_handoff::{timer::*, *};

#[test]
fn midnight_handoff_at_one_nanosecond() {
    let inserted = Clock(366 * 16 + 4, 86399, 999999999);
    let midnight = Clock(8192 + 30, 0, 0);
    let deadlines = Thresholds::from_insertion(inserted, 0.75e-9).unwrap();
    assert_eq!(deadlines.primary, Some(midnight));
    assert_eq!(deadlines.secondary, Some(Clock(midnight.0, 59, 999999999)));
    let mut tree = [(42, deadlines)].into();
    let mut state = TrackerProjection::default();
    state.heights.insert(
        42,
        HeightEntry {
            selected: Some([7; 32]),
            candidates: [([7; 32], [[8; 32]].into())].into(),
        },
    );
    let registry = [(9, [([8; 32], [1; 20])].into())].into();
    assert!(
        state
            .drain_pending_tree(&mut tree, inserted, &registry, 9)
            .is_empty()
    );
    let rows = state.drain_pending_tree(&mut tree, midnight, &registry, 9);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].height, 42);
    assert!(tree.is_empty());
}

#[test]
fn leap_and_range_boundaries() {
    let leap = Clock(20, 59, 1_500_000_000);
    let primary = |d| {
        Thresholds::from_insertion(leap, d)
            .unwrap()
            .primary
            .unwrap()
    };
    assert_eq!(primary(0.25), Clock(20, 59, 1_750_000_000));
    assert_eq!(primary(0.5), Clock(20, 60, 0));
    assert_eq!(primary(1.0), Clock(20, 60, 500_000_000));
    let end = Thresholds::from_insertion(FALLBACK, 1.0).unwrap();
    assert_eq!(
        end,
        Thresholds {
            primary: None,
            secondary: None
        }
    );
    assert_eq!(Budget::new(1001).decide(FALLBACK, end), Action::Extract);
    for d in [-1., f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX] {
        assert_eq!(primary(d), leap);
    }
    for c in [
        Clock(20, 86400, 0),
        Clock(20, 59, 2_000_000_000),
        Clock(20, 58, 1_000_000_000),
        Clock(0, 0, 0),
    ] {
        assert_eq!(Thresholds::from_insertion(c, 0.), None);
    }
}

#[test]
fn microsecond_overflow_reopens_primary_before_eviction() {
    let inserted = Clock(20, 0, 0);
    let now = Clock(20, 60, 0);
    let edge = f64::MAX / 1e6;
    let mut budget = Budget::new(1001);
    let thresholds = |d| Thresholds::from_insertion(inserted, d).unwrap();
    assert_eq!(
        budget.decide(now, thresholds(edge.next_up())),
        Action::Extract
    );
    assert_eq!(
        budget.decide(now, thresholds(edge.next_down())),
        Action::Evict
    );
    assert_eq!(budget.decide(now, thresholds(2_f64.powi(64))), Action::Keep);
}
