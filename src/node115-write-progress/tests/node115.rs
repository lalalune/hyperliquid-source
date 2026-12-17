use node115_write_progress::*;
// 0x2b7afc0. Raw helper outcomes are supplied, including impossible writes.
#[test]
fn pending_preserves_slice_and_completion_waits_for_next_length_test() {
    assert_eq!(charge(u64::MAX, 3), 2);
    let p = advance(10, 3, 2, 99);
    assert_eq!(
        p,
        Progress {
            pointer: 10,
            remaining: 3,
            route: PENDING,
            argument: 0,
            inner_state: Some(3)
        }
    );
    let done = advance(p.pointer, p.remaining, 0, 3);
    assert_eq!(
        (done.pointer, done.remaining, done.route, done.inner_state),
        (13, 0, CONTINUE, None)
    );
    let next = advance(done.pointer, done.remaining, 2, 99);
    assert_eq!((next.route, next.inner_state), (COMPLETE, Some(1)));
}
#[test]
fn zero_success_and_overshoot_have_distinct_store_order() {
    assert_eq!(
        advance(10, 3, 0, 0),
        Progress {
            pointer: 10,
            remaining: 3,
            route: TRANSFORM,
            argument: 0x1700000003,
            inner_state: Some(1)
        }
    );
    assert_eq!(
        advance(10, 3, 0, 4),
        Progress {
            pointer: 1,
            remaining: 0,
            route: BOUNDS_FAILURE,
            argument: 0,
            inner_state: None
        }
    );
}
