use node115_claim_rewards::*;
use std::mem::{offset_of, size_of};

#[test]
fn record_layout_and_bounds_order() {
    assert_eq!(size_of::<ClaimEvent>(), 248);
    assert_eq!(offset_of!(ClaimEvent, label), 32);
    assert_eq!(offset_of!(ClaimEvent, quantity), 56);
    assert_eq!(offset_of!(ClaimEvent, context), 200);
    assert_eq!(offset_of!(ClaimEvent, state_bytes), 232);
    let state = EventState {
        tag: 1,
        word_08: 12,
        word_28: 43,
        bytes_60: [9; 12],
        mode_170a: 4,
    };
    let labels = LabelContext {
        before_tokens: [0; 3],
        tokens: vec![],
        after_tokens: [0; 3],
        book: (),
    };
    let mut called = false;
    let err = state.record(
        [0; 20],
        (0, 2),
        &[],
        &labels,
        |m, a, b, c| {
            called = true;
            assert_eq!((m, a, b, c), (4, 43, 12, 0));
            [7; 32]
        },
        |_, _| -> Result<_, ()> { panic!("lookup before bounds check") },
    );
    assert!(called);
    assert_eq!(err.unwrap_err(), Fault::MissingMetadata);
}
