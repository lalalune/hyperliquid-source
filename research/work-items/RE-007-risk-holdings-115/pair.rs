// SPDX-License-Identifier: MIT
// Same four additive sites as the independent Position::merge comparison.
// The two-pass parent supplies an actual enum niche and passes a boolean.
use super::PairRow;
use node115_overflow_event::overflow_event::{Kind, overflow_event};

macro_rules! sum {
    ($name:ident, $t:ty, $sat:expr) => {
        #[inline]
        fn $name(x: $t, y: $t) -> $t {
            match x.checked_add(y) {
                Some(result) => result,
                None => {
                    overflow_event(Kind::K0);
                    $sat(x, y)
                }
            }
        }
    };
}
#[inline]
fn clamp_signed(x: i64, y: i64) -> i64 {
    (i128::from(x) + i128::from(y)).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}
include!("arithmetic/impl_ntl.rs");
include!("arithmetic/impl_sz.rs");
include!("arithmetic/mod.rs");

#[inline]
fn adjust(dst: &mut i64, incoming: i64) {
    *dst = adjust_sum(*dst, incoming)
}

pub(crate) fn merge(p: &mut PairRow, _asset: usize, other: &PairRow, _flag: bool) {
    if p.size == 0 {
        p.leverage = other.leverage;
    }
    let value = value_sum(p.extra, other.extra);
    let gross = gross_sum(p.size.unsigned_abs(), other.size.unsigned_abs());
    p.size = net_sum(p.size, other.size);
    p.extra = if gross > value || gross.checked_sub(1).is_none_or(|last| last >= value) {
        0
    } else {
        (value / gross)
            .checked_mul(p.size.unsigned_abs())
            .filter(|&v| v < i64::MAX as u64)
            .unwrap_or(0)
    };
    adjust(&mut p.adjustments[0], other.adjustments[0]);
    adjust(&mut p.adjustments[1], other.adjustments[1]);
    adjust(&mut p.adjustments[2], other.adjustments[2]);
}
