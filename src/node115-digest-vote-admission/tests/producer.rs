#![cfg(feature = "producer")]
use node115_digest_reference_handoff::timer::*;
use node115_digest_vote_admission::{support::Payload, tracker::*};
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
};

fn setup() -> (History, PendingProducer) {
    let mut history = History::new();
    for h in (0..64).chain([50001, 50002]) {
        for id in 1..=3 {
            let s = history
                .entry(h)
                .or_default()
                .candidates
                .entry([id; 32])
                .or_default();
            for k in 1..=2 {
                if k == 1 || id > 1 {
                    s.long.insert([k; 32], Payload([k; 72]));
                }
                if k == 1 || id != 2 {
                    s.short.insert([k; 20], Payload([k; 72]));
                }
            }
        }
    }
    history.get_mut(&50002).unwrap().selected = Some([1; 32]);
    (
        history,
        PendingProducer {
            pending: PendingStorage::Tree(Default::default()),
            watermark: 0,
            match_word: 0xffff,
        },
    )
}

#[test]
fn thresholds_to_promotion_and_retention() {
    for (fraction, total, winner) in [
        (-0., u64::MAX, Some(2)),
        (0.5, 2, Some(3)),
        (0.5, 1, Some(2)),
        (1., 2, None),
        (f64::NAN, 2, None),
        (f64::from_bits(0.5f64.to_bits() - 1), 2, Some(2)),
    ] {
        let (mut history, mut state) = setup();
        let calls = Cell::new(0);
        let gate = RecheckContext {
            weights: &[([1; 32], 2), ([2; 32], 1)].into(),
            eligible: &[[1; 20], [2; 20]].into(),
            fraction,
            stored_total: total,
        };
        let n = if winner.is_some() { 65 } else { 0 };
        assert_eq!(
            gate.apply(&mut history, &mut state, 0, Clock(20, 1, 0), || calls
                .set(calls.get() + 1)),
            Some(n)
        );
        assert_eq!(calls.get(), n);
        assert_eq!(history[&50002].selected, Some([1; 32]));
        assert_eq!(history.contains_key(&0), n == 0);
        assert_eq!(
            (state.watermark, state.match_word),
            if n > 0 { (50001, 1) } else { (0, 0xffff) }
        );
        for h in (1..64).chain([50001]) {
            assert_eq!(history[&h].selected, winner.map(|id| [id; 32]));
        }
        let PendingStorage::Tree(ref tree) = state.pending else {
            panic!()
        };
        assert_eq!(tree.len(), n);
        if n > 0 {
            assert!(tree.keys().copied().eq((0..64).chain([50001])));
        }
        assert_eq!(
            gate.apply(
                &mut history,
                &mut state,
                50002,
                Clock(20, 2, 0),
                || panic!()
            ),
            Some(0)
        );
    }
}

#[test]
fn interrupted_first_force_sees_complete_selection() {
    let (mut history, mut state) = setup();
    let gate = RecheckContext {
        weights: &[([1; 32], 2), ([2; 32], 1)].into(),
        eligible: &[[1; 20], [2; 20]].into(),
        fraction: 0.5,
        stored_total: 2,
    };
    history.remove(&0);
    assert!(
        catch_unwind(AssertUnwindSafe(|| gate.apply(
            &mut history,
            &mut state,
            1,
            Clock(20, 1, 0),
            || panic!("force")
        )))
        .is_err()
    );
    assert_eq!(state.watermark, 1);
    assert_eq!(state.match_word, 0xffff);
    assert!(matches!(state.pending, PendingStorage::Tree(t) if t.is_empty()));
    assert_eq!(history[&50001].selected, Some([3; 32]));
    assert!(history.contains_key(&1));
}
