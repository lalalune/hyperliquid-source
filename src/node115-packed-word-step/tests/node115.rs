use node115_packed_word_step::{prepare_capacity, try_decrement, WordStep::*};
use std::sync::atomic::{AtomicU64, Ordering};
// Constructor 0x47710e0 and local gates before CAS at 0x4770f40.
#[test]
fn flag_takes_precedence_over_empty_and_blocks_decrement() {
    assert_eq!(prepare_capacity((1 << 61) - 1), Some((1 << 62) - 2));
    assert_eq!(prepare_capacity(1 << 61), None);
    for (initial, route, after) in [
        (1, FlagGate, 1),
        (u64::MAX, FlagGate, u64::MAX),
        (0, EmptyGate, 0),
        (2, Decremented, 0),
        (1 << 63, Decremented, (1 << 63) - 2),
    ] {
        let word = AtomicU64::new(initial);
        assert_eq!(try_decrement(&word), route);
        assert_eq!(word.load(Ordering::SeqCst), after);
    }
}
