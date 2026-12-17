use node115_digest_reference_handoff::{timer::*, *};
use std::collections::BTreeMap;

#[test]
fn secondary_room_is_fixed_before_primary_removals() {
    let now = Clock(-1, u32::MAX, 9);
    let early = Thresholds {
        primary: None,
        secondary: Some(now),
    };
    let primary = Thresholds {
        primary: Some(now),
        ..early
    };
    let mut pending: BTreeMap<_, _> = (0..1002).rev().map(|h| (h, early)).collect();
    for h in [0, 1, 3, 1001] {
        pending.insert(h, primary);
    }
    let id = [5; 32];
    let address = [6; 20];
    let registry = [(7, [(id, address)].into())].into();
    let mut tracker = TrackerProjection::default();
    // 0 misses, 1 queues an empty row, 2 and 4 must never enqueue.
    for h in [1, 2, 3, 4, 5, 1001] {
        let digest = [h as u8; 32];
        let member = if h == 1 { [9; 32] } else { id };
        tracker.heights.insert(
            h,
            HeightEntry {
                selected: Some(digest),
                candidates: [(digest, [member].into())].into(),
            },
        );
    }
    tracker.extract_selected(5, &registry, 7);
    let history = tracker.heights.clone();
    let rows = tracker.drain_pending_tree(&mut pending, now, &registry, 7);
    assert_eq!(
        rows.iter().map(|r| r.height).collect::<Vec<_>>(),
        [5, 3, 1001]
    );
    assert!(pending.keys().copied().eq(5..1001));
    assert_eq!(tracker.heights, history);
    assert!(tracker.ready.is_empty());
    assert!(
        tracker
            .drain_pending_tree(&mut pending, now, &registry, 7)
            .is_empty()
    );
    assert_eq!(pending.len(), 996);
}

#[test]
fn fallback_is_a_real_comparison_value() {
    let mut budget = Budget::new(1001);
    let both = Thresholds {
        primary: None,
        secondary: None,
    };
    assert_eq!(
        budget.decide(Clock(0x7fff_d6de, 86399, 999_999_998), both),
        Action::Keep
    );
    assert_eq!(budget.decide(FALLBACK, both), Action::Extract);
    let later = Thresholds {
        primary: Some(Clock(i32::MAX, 0, 0)),
        ..both
    };
    assert_eq!(budget.decide(FALLBACK, later), Action::Evict);
    assert_eq!(budget.decide(FALLBACK, later), Action::Keep);
}
