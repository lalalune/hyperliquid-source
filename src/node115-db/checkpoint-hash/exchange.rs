//! Storage-side root capture at 0x4e34320 and 0x4e34ce0 on node #115.
use node115_abci::abci_hash::{ROOT_CAPTURE_SLOT_COUNT, ReductionNode};

/// Run the 59-slot capture and retain the result through the timing diagnostic.
/// Dispatch supplies the field visitors. Only status 4 transfers ownership to
/// the reducer. On failure the partially filled slots stay live until after
/// the diagnostic, including if it unwinds.
pub fn capture_exchange_root<T>(
    dispatch: impl FnOnce(&mut [Option<T>]) -> u8,
    reduce: impl FnOnce(Vec<Option<T>>) -> ReductionNode,
    observe: impl FnOnce(),
) -> ReductionNode {
    let mut slots = Vec::with_capacity(ROOT_CAPTURE_SLOT_COUNT);
    slots.resize_with(ROOT_CAPTURE_SLOT_COUNT, || None);
    let result = if dispatch(&mut slots) == 4 {
        reduce(slots)
    } else {
        ReductionNode::Leaf([0; 32])
    };
    observe();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_abci::abci_hash::ReductionRow;
    use std::{cell::Cell, panic::AssertUnwindSafe};

    struct Held<'a>(&'a Cell<bool>);

    impl Drop for Held<'_> {
        fn drop(&mut self) {
            assert!(self.0.replace(false));
        }
    }

    #[test]
    fn only_status_four_moves_the_slots_before_observation() {
        for status in 0..=u8::MAX {
            let held = Cell::new(true);
            let root = capture_exchange_root(
                |slots| {
                    assert_eq!(slots.len(), 59);
                    assert!(slots.iter().all(Option::is_none));
                    slots[58] = Some(Held(&held));
                    status
                },
                |slots| {
                    assert_eq!(status, 4);
                    assert!(slots[58].is_some());
                    ReductionNode::Nested(vec![ReductionRow {
                        index: 58,
                        value: ReductionNode::Leaf([7; 32]),
                    }])
                },
                || assert_eq!(held.get(), status != 4),
            );
            assert!(!held.get());
            if status == 4 {
                assert!(matches!(root, ReductionNode::Nested(ref v) if v[0].index == 58));
            } else {
                assert_eq!(root, ReductionNode::Leaf([0; 32]));
            }
        }
    }

    #[test]
    fn observation_panic_releases_the_partially_filled_vector() {
        let held = Cell::new(true);
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            capture_exchange_root(
                |slots| {
                    slots[0] = Some(Held(&held));
                    3
                },
                |_| unreachable!(),
                || {
                    assert!(held.get());
                    panic!("diagnostic");
                },
            )
        }));
        let error = outcome.unwrap_err();
        assert_eq!(error.downcast_ref::<&str>(), Some(&"diagnostic"));
        assert!(!held.get());
    }
}
