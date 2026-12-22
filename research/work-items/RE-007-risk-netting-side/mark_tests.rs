// SPDX-License-Identifier: MIT
#[path = "mark.rs"]
mod convert;
use std::cell::Cell;

fn change(tag: u32, input: &Cell<i64>, delta: i64) -> Option<i64> {
    let mark = convert::cross_mark(tag, input)?;
    Some(if tag == 0 { mark.checked_mul(delta)? } else { 0 })
}

#[test]
fn mark_sign_and_overflow() {
    let mut count = 0;
    for m in [i64::MIN, -1, 0, 1, 2, 3, 100, 1 << 31, 1 << 32, i64::MAX] {
        let mark = Cell::new(m);
        for x in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
            let edge = if m > 0 { x / m } else { x };
            for d in [edge.checked_sub(1), Some(edge), edge.checked_add(1)].into_iter().flatten() {
                // Node +0x1b7 rejects negatives. +0x1c1 takes the add edge only on no overflow.
                let wide = i128::from(m) * i128::from(d);
                let expected = if m < 0 { None } else { i64::try_from(wide).ok() };
                assert_eq!(change(0, &mark, d), expected, "mark={m} delta={d}");
                assert_eq!(change(1, &mark, d), Some(0));
                count += 1;
            }
        }
    }
    assert_eq!(count, 202);
}
