//! Target-grounded boundary and adversarial tests for node #115's TCP write
//! progress state machine (RE-012-write-progress-115, VA 0x2b7afc0).

use node115_write_progress::{
    BOUNDS_FAILURE, COMPLETE, CONTINUE, PENDING, Progress, TRANSFORM, advance, charge,
    node115_progress_probe,
};

#[test]
fn charge_wraps_on_u64_overflow() {
    assert_eq!(charge(100, 25), 125);
    assert_eq!(charge(u64::MAX - 5, 10), 4);
    assert_eq!(charge(0, 0), 0);
}

#[test]
fn advance_routes_all_captured_state_transitions() {
    // remaining == 0 -> COMPLETE takes precedence even when status != 0
    assert_eq!(
        advance(0x1000, 0, 2, 99),
        Progress {
            pointer: 0x1000,
            remaining: 0,
            route: COMPLETE,
            argument: 0,
            inner_state: Some(1),
        }
    );

    // status == 2 -> PENDING with inner_state Some(3)
    assert_eq!(
        advance(0x1000, 64, 2, 0x9999),
        Progress {
            pointer: 0x1000,
            remaining: 64,
            route: PENDING,
            argument: 0,
            inner_state: Some(3),
        }
    );

    // status != 0 and != 2 -> TRANSFORM preserving error value and inner_state Some(1)
    assert_eq!(
        advance(0x1000, 64, 1, 0xCAFE),
        Progress {
            pointer: 0x1000,
            remaining: 64,
            route: TRANSFORM,
            argument: 0xCAFE,
            inner_state: Some(1),
        }
    );

    // status == 0, value > remaining -> BOUNDS_FAILURE with native sentinel (pointer=1, remaining=0)
    assert_eq!(
        advance(0x2000, 16, 0, 17),
        Progress {
            pointer: 1,
            remaining: 0,
            route: BOUNDS_FAILURE,
            argument: 0,
            inner_state: None,
        }
    );

    // status == 0, value == 0 -> WriteZero TRANSFORM with observed sentinel 0x1700000003
    assert_eq!(
        advance(0x2000, 16, 0, 0),
        Progress {
            pointer: 0x2000,
            remaining: 16,
            route: TRANSFORM,
            argument: 0x1700_0000_03,
            inner_state: Some(1),
        }
    );

    // status == 0, 0 < value <= remaining -> CONTINUE advancing pointer (wrapping) and decrementing remaining
    assert_eq!(
        advance(u64::MAX - 3, 16, 0, 10),
        Progress {
            pointer: 6,
            remaining: 6,
            route: CONTINUE,
            argument: 0,
            inner_state: None,
        }
    );

    // Exact completion step: value == remaining -> CONTINUE with remaining 0, next call -> COMPLETE
    let step1 = advance(0x3000, 12, 0, 12);
    assert_eq!(
        step1,
        Progress {
            pointer: 0x300C,
            remaining: 0,
            route: CONTINUE,
            argument: 0,
            inner_state: None,
        }
    );
    let step2 = advance(step1.pointer, step1.remaining, 0, 0);
    assert_eq!(step2.route, COMPLETE);
    assert_eq!(step2.inner_state, Some(1));
}

#[test]
fn extern_c_progress_probe_writes_all_six_words() {
    let mut out = [0u64; 6];
    unsafe {
        node115_progress_probe(out.as_mut_ptr(), 0x4000, 100, 0, 40, 500);
    }
    assert_eq!(out, [0x4028, 60, CONTINUE, 0, 0, 600]);

    unsafe {
        node115_progress_probe(out.as_mut_ptr(), 0x4000, 100, 0, 0, u64::MAX - 10);
    }
    assert_eq!(out, [0x4000, 100, TRANSFORM, 0x1700_0000_03, 1, 89]);
}
