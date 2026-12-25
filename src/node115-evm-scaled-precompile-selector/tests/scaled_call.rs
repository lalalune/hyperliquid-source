#[path = "../scaled_call.rs"]
mod scaled_call;

use scaled_call::{run_scaled, Input};
use std::cell::RefCell;
use std::hint::black_box;

fn address(last: u8) -> [u8; 20] {
    let mut key = [0; 20];
    key[19] = last;
    key
}

#[test]
fn borrow_lifetime_on_both_callback_exits() {
    let memory = RefCell::new(vec![11, 22, 33]);
    for (range, held, expected) in [
        (1..3, true, &[22, 33][..]),
        (3..3, true, &[]),
        (2..1, false, &[]),
        (2..4, false, &[]),
        (4..4, false, &[]),
        (usize::MAX..0, false, &[]),
    ] {
        for fail in [false, true] {
            let got = run_scaled(
                true,
                &address(9),
                Input::Shared(&memory, range.clone()),
                119,
                |key, bytes, budget| {
                    assert_eq!((*key, bytes, budget), (address(9), expected, 11));
                    assert_eq!(memory.try_borrow_mut().is_err(), held, "{range:?}");
                    if fail {
                        Err(17)
                    } else {
                        Ok((23, u64::MAX))
                    }
                },
            );
            assert_eq!(got, Some(if fail { Err(17) } else { Ok((23, u64::MAX)) }));
            assert!(memory.try_borrow_mut().is_ok());
        }
    }
}

#[test]
fn fallback_and_direct_input_skip_shared_borrow() {
    let memory = RefCell::new(vec![1]);
    let _exclusive = memory.borrow_mut();
    for (flag, key) in [(false, 9), (true, 2)] {
        assert_eq!(
            run_scaled::<(), ()>(
                flag,
                &address(key),
                Input::Shared(&memory, 0..1),
                0,
                |_, _, _| unreachable!()
            ),
            None
        );
    }
    assert_eq!(
        run_scaled(
            true,
            &address(1),
            Input::Direct(&[5]),
            6,
            |_, bytes, gas| Ok::<_, ()>((bytes[0], gas))
        ),
        Some(Ok((5, 5)))
    );
}

#[test]
#[should_panic(expected = "already mutably borrowed")]
fn conflict_precedes_invalid_range_fallback() {
    let memory = RefCell::new(vec![1]);
    let _exclusive = memory.borrow_mut();
    let _ = run_scaled::<(), ()>(
        true,
        &address(9),
        Input::Shared(&memory, 1..2),
        0,
        |_, _, _| unreachable!(),
    );
}

#[test]
fn unsigned_division_and_saturation_boundaries() {
    for (key, d) in [
        (1, 5u64),
        (5, 10),
        (6, 10),
        (7, 10),
        (8, 10),
        (9, 10),
        (10, 40),
    ] {
        for gas in [d - 1, d, u32::MAX as u64, 1 << 32, u64::MAX] {
            for cost in [0, u64::MAX / d, u64::MAX / d + 1] {
                let memory = RefCell::new(vec![]);
                let got = run_scaled(
                    true,
                    &address(key),
                    Input::Shared(&memory, 0..0),
                    black_box(gas),
                    |_, _, budget| Ok::<_, ()>((budget, black_box(cost))),
                );
                let product = u128::from(cost) * u128::from(d);
                assert_eq!(
                    got,
                    Some(Ok((gas / d, u64::try_from(product).unwrap_or(u64::MAX))))
                );
                assert!(memory.try_borrow_mut().is_ok());
            }
        }
    }
}
