#[path = "../copy_dispatch.rs"]
mod dispatch;
use dispatch::{copy_dispatch, CopyDispatch::*};

#[test]
fn bounds_precede_length_limit() {
    let high = 1 << 63;
    assert_eq!(
        copy_dispatch(0, 0, u64::MAX, high - 1, high),
        OutOfBounds {
            requested: high,
            remaining: high - 1
        }
    );
    assert_eq!(copy_dispatch(0, 0, high, high, high), LengthOverflow);
    assert_eq!(copy_dispatch(0, 0, high, high, high - 1), Allocate);
}

#[test]
fn clamp_and_borrow_at_request_boundary() {
    let tag = (1 << 32) + 1;
    assert_eq!(copy_dispatch(tag, 2, 3, 4, 0), Empty);
    assert_eq!(copy_dispatch(tag, 9, 3, 4, 4), Allocate);
    assert_eq!(
        copy_dispatch(tag, 9, 3, 4, 5),
        OutOfBounds {
            requested: 5,
            remaining: 4
        }
    );
}
