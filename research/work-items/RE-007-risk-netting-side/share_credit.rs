// SPDX-License-Identifier: MIT
#[inline(always)]
fn pay_share(cash: i64, share: i64) -> i64 {
    let (sum, overflow) = cash.overflowing_add(share);
    if overflow {
        std::hint::cold_path();
        crate::balance_limit();
        if cash < 0 { i64::MIN } else { i64::MAX }
    } else {
        sum
    }
}

#[cfg(test)]
mod cases {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn signed_boundaries() {
        for cash in [i64::MIN, i64::MIN + 1, -2, -1, 0, 1, 2, i64::MAX - 1, i64::MAX] {
            for share in [i64::MIN, i64::MIN + 1, -2, -1, 0, 1, 2, i64::MAX - 1, i64::MAX] {
                let wide = i128::from(cash) + i128::from(share);
                let expected = wide.clamp(i128::from(i64::MIN), i128::from(i64::MAX));
                assert_eq!(i128::from(pay_share(cash, share)), expected);
                assert_eq!(REPORTS.swap(0, Ordering::Relaxed), usize::from(expected != wide));
            }
        }
    }
}

#[cfg(test)]
static REPORTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn balance_limit() {
    REPORTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}
