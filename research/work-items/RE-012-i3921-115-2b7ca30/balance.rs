// RE-012 #3921. Arithmetic projection only, after a successful lookup.
// The target also calls a helper on overflow. This model omits its effects.
#![no_std]

pub const fn cross_value(base: i64, extra: Option<i64>) -> i64 {
    let adjustment = match extra {
        Some(value) => value,
        None => 0,
    };
    base.saturating_add(adjustment)
}

pub const fn coin_side(base: i64, lookup: i64) -> i64 {
    cross_value(base, Some(lookup))
}

const _: () = {
    assert!(coin_side(5, 0) == cross_value(5, None));
    assert!(coin_side(5, -7) == -2);
    assert!(coin_side(5, 7) == 12);
    assert!(coin_side(i64::MAX, 1) == i64::MAX);
    assert!(coin_side(i64::MIN, -1) == i64::MIN);
    assert!(coin_side(i64::MIN, i64::MAX) == -1);
};

// 4480338..448034b and 4480cd2..4480cfc, including the wrapped sign mask.
const fn consumer(base: i64, tag: u64, payload: i64) -> i64 {
    let addend = if tag & 1 == 0 { 0 } else { payload };
    let sum = base.wrapping_add(addend);
    if (base ^ sum) & (addend ^ sum) < 0 {
        (sum >> 63) ^ i64::MIN
    } else {
        sum
    }
}

const _: () = {
    let values = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    let mut i = 0;
    while i < values.len() {
        let mut j = 0;
        while j < values.len() {
            let (base, extra) = (values[i], values[j]);
            assert!(consumer(base, 1, extra) == coin_side(base, extra));
            assert!(consumer(base, 0, extra) == cross_value(base, None));
            if extra != 0 && base == 0 {
                assert!(coin_side(base, extra) != cross_value(base, None));
            }
            j += 1;
        }
        i += 1;
    }
};
