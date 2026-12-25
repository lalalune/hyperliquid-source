#[path = "../main.rs"]
mod guards;

use node115_risk_spot_balance_guards::selection::guarded_ring;
use std::collections::VecDeque;

#[test]
fn wrapped_ring_and_guard_result() {
    let mut a = [0; 20];
    let mut b = a;
    a[3] = 23;
    b[19] = 1;
    b[3] = 42;
    let mut rows = VecDeque::with_capacity(4);
    rows.extend([[77; 5]; 3]);
    rows.pop_front();
    rows.pop_front();
    rows.pop_front();
    for amount in [u64::MAX, 1, 0, 3] {
        rows.push_back([11, 12, 13, 14, amount]);
    }
    assert!(!rows.as_slices().1.is_empty());
    let ptr = rows.front().unwrap() as *const _;
    let mut reports = vec![];
    let result = guarded_ring(
        &[[0; 15]],
        &[b, a],
        0,
        1,
        |keys| {
            assert_eq!(keys.tokens, [23, 42]);
            rows
        },
        |code| reports.push(code),
        |user, token, amount| {
            assert_eq!((user[0], user[19], token, amount), (50, 42, 42, u64::MAX));
            Ok(999)
        },
    )
    .unwrap();
    assert_eq!(reports, [0, 0]);
    assert_eq!(result.front().unwrap() as *const _, ptr);
    assert_eq!(result.len(), 4);
    assert_eq!(result[3][4], 3);
}

#[test]
fn missing_user_and_lookup_short_circuit() {
    let sc = guards::SpotClearinghouse {
        head: [0; 0x370],
        user_states: 0,
    };
    for wei in [0, 1] {
        let got = guarded_ring(
            &[[0; 15]],
            &[[0; 20]],
            0,
            0,
            |_| VecDeque::from([[0, 0, 0, 123, wei]]),
            |_| unreachable!(),
            |user, token, amount| match guards::spot_available_caller(&sc, user, token, amount) {
                0 => Ok(0),
                0x14 => Err(0x14),
                _ => unreachable!(),
            },
        );
        assert_eq!(got.err(), if wei == 0 { None } else { Some(0x14) });
    }
    let miss = guarded_ring(
        &[],
        &[],
        0,
        0,
        |_| unreachable!(),
        |_| unreachable!(),
        |_, _, _| unreachable!(),
    );
    assert_eq!(miss, Err(0x18));
}
