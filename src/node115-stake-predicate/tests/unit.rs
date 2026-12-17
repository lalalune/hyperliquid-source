// SPDX-License-Identifier: MIT
//! Target-grounded unit and adversarial boundary tests for `node115-stake-predicate`
//! (Node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_stake_predicate::{predicate, InvalidView, Observation, Row};

fn key(b0: u8) -> [u8; 20] {
    let mut k = [0u8; 20];
    k[0] = b0;
    k
}

fn key_last(b0: u8, b19: u8) -> [u8; 20] {
    let mut k = [0u8; 20];
    k[0] = b0;
    k[19] = b19;
    k
}

fn row(b0: u8, weight: u64) -> Row {
    Row {
        key: key(b0),
        weight,
    }
}

#[test]
fn bounds_and_order_errors_with_bounds_priority() {
    // Empty backing slice requires head == 0 and live == 0.
    assert_eq!(
        predicate(&[], 0, 0, &[]),
        Ok(Observation {
            selected_sum: 0,
            total_sum: 0,
            passes: false,
        })
    );
    assert_eq!(predicate(&[], 1, 0, &[]), Err(InvalidView::Bounds));
    assert_eq!(predicate(&[], 0, 1, &[]), Err(InvalidView::Bounds));

    // Unsorted backing rows, but bounds error takes priority over ordering.
    let unsorted = [row(20, 10), row(10, 20)];
    assert_eq!(predicate(&unsorted, 2, 2, &[]), Err(InvalidView::Bounds));
    assert_eq!(predicate(&unsorted, 0, 3, &[]), Err(InvalidView::Bounds));

    // Valid bounds with unsorted live keys returns Order.
    assert_eq!(predicate(&unsorted, 0, 2, &[]), Err(InvalidView::Order));
    // Valid wrapped view where head=1, live=2 -> logical [10, 20] is sorted.
    assert!(predicate(&unsorted, 1, 2, &[]).is_ok());

    // Nonempty backing slice with live == 0 allows any head < len and ignores unsorted inactive rows.
    assert_eq!(
        predicate(&unsorted, 1, 0, &[key(10)]),
        Ok(Observation {
            selected_sum: 0,
            total_sum: 0,
            passes: false,
        })
    );
}

#[test]
fn strict_two_thirds_threshold_boundaries_and_u128_widening() {
    // Exact 2/3 tie: 2 * 30 == 3 * 20 -> strict `<` is false.
    let rows = [row(1, 20), row(2, 10)];
    assert_eq!(
        predicate(&rows, 0, 2, &[key(1)]),
        Ok(Observation {
            selected_sum: 20,
            total_sum: 30,
            passes: false,
        })
    );

    // Strictly above 2/3 by 1: 2 * 30 < 3 * 21 (60 < 63) -> true.
    let rows_pass = [row(1, 21), row(2, 9)];
    assert_eq!(
        predicate(&rows_pass, 0, 2, &[key(1)]),
        Ok(Observation {
            selected_sum: 21,
            total_sum: 30,
            passes: true,
        })
    );

    // Zero total and zero selected: 0 < 0 -> false.
    let zero_rows = [row(1, 0), row(2, 0)];
    assert_eq!(
        predicate(&zero_rows, 0, 2, &[key(1), key(2)]),
        Ok(Observation {
            selected_sum: 0,
            total_sum: 0,
            passes: false,
        })
    );

    // u64::MAX saturation without u64 overflow in `2 * total < 3 * selected`.
    let huge = [row(1, u64::MAX), row(2, u64::MAX)];
    assert_eq!(
        predicate(&huge, 0, 2, &[key(1), key(2)]),
        Ok(Observation {
            selected_sum: u64::MAX,
            total_sum: u64::MAX,
            passes: true,
        })
    );

    // Saturating total_sum = u64::MAX, selected = u64::MAX / 3 * 2 = 12_297_829_382_473_034_410:
    // 2 * u64::MAX = 36_893_488_147_419_103_230 == 3 * 12_297_829_382_473_034_410 -> exact tie (false)!
    let exact_two_thirds_max = (u64::MAX / 3) * 2;
    let max_tie = [row(1, exact_two_thirds_max), row(2, u64::MAX - exact_two_thirds_max)];
    assert_eq!(
        predicate(&max_tie, 0, 2, &[key(1)]),
        Ok(Observation {
            selected_sum: exact_two_thirds_max,
            total_sum: u64::MAX,
            passes: false,
        })
    );
    // +1 above exact 2/3 of u64::MAX passes strictly.
    let max_pass = [row(1, exact_two_thirds_max + 1), row(2, u64::MAX - exact_two_thirds_max - 1)];
    assert_eq!(
        predicate(&max_pass, 0, 2, &[key(1)]),
        Ok(Observation {
            selected_sum: exact_two_thirds_max + 1,
            total_sum: u64::MAX,
            passes: true,
        })
    );
}

#[test]
fn wrapped_seam_tie_rule_and_segment_last_equal_duplicates() {
    // Physical layout (head = 3, live = 6, capacity = 6):
    //   first  (indices 3..6): key(10):w1, key(10):w2, key(20):w10
    //   second (indices 0..3): key(20):w20 [seam!], key(20):w30, key(30):w40
    let rows = [
        row(20, 20), // [0] seam row
        row(20, 30), // [1]
        row(30, 40), // [2]
        row(10, 1),  // [3] head
        row(10, 2),  // [4]
        row(20, 10), // [5]
    ];
    // Total = 20 + 30 + 40 + 1 + 2 + 10 = 103.
    // Querying key(20) hits seam equality immediately -> weight 20 (NOT 10, NOT 30).
    // Querying key(10) < seam -> last_equal in first segment -> weight 2 (NOT 1).
    // Querying missing key(15) adds 0.
    // Querying key(30) > seam -> last_equal in second segment -> weight 40.
    // Querying key(20) twice adds 20 twice (repeated selected keys contribute each time).
    let obs = predicate(&rows, 3, 6, &[key(20), key(10), key(15), key(30), key(20)]).unwrap();
    assert_eq!(
        obs,
        Observation {
            selected_sum: 20 + 2 + 0 + 40 + 20, // 82
            total_sum: 103,
            passes: true, // 2*103=206 < 3*82=246
        }
    );
}

#[test]
fn unsigned_20byte_ordering_and_duplicate_selected_saturation() {
    let rows = [
        Row { key: key_last(0x7f, 0xff), weight: 10 },
        Row { key: key_last(0x80, 0x00), weight: u64::MAX - 5 },
        Row { key: [0xff; 20], weight: 100 },
    ];
    // Repeatedly selecting row 1 saturates selected_sum to u64::MAX; total_sum also saturates to u64::MAX.
    let obs = predicate(
        &rows,
        0,
        3,
        &[key_last(0x80, 0x00), key_last(0x80, 0x00)],
    )
    .unwrap();
    assert_eq!(
        obs,
        Observation {
            selected_sum: u64::MAX,
            total_sum: u64::MAX,
            passes: true,
        }
    );
}
