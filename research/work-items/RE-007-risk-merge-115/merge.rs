// SPDX-License-Identifier: MIT
//! RE-007 #3916. Pair merge called from 0x4206208.
//! The caller supplies context and an ID in addition to the two rows.
#![forbid(unsafe_code)]

#[path = "../../../src/node115-position-transition/src/merge.rs"]
mod model;
pub use model::Position;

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

// Negative comparison. The same signed result from saturating_add emits
// four extra LEAs in the cold blocks with this compiler.
#[cfg(narrow)]
#[inline]
fn clamp_signed(x: i64, y: i64) -> i64 {
    x.saturating_add(y)
}

#[cfg(not(narrow))]
#[inline]
fn clamp_signed(x: i64, y: i64) -> i64 {
    (i128::from(x) + i128::from(y)).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

// The compiler generates the diagnostic records from four macro invocations.
// build.sh places them at the coordinates decoded from the #115 location records.
include!(concat!(env!("QTY_DIR"), "/impl_ntl.rs"));
include!(concat!(env!("QTY_DIR"), "/impl_sz.rs"));
include!(concat!(env!("QTY_DIR"), "/mod.rs"));

#[inline]
fn adjust(dst: &mut i64, incoming: i64) {
    *dst = adjust_sum(*dst, incoming);
}

#[inline]
fn revalue(value: u64, gross: u64, size: i64) -> u64 {
    // The early exit for a sub-unit quotient precedes the checked range test.
    // A missing final unit means gross is zero. Neither exit divides.
    if gross > value || gross.checked_sub(1).is_none_or(|last| last >= value) {
        return 0;
    }
    let unit = value / gross;
    unit.checked_mul(size.unsigned_abs())
        .filter(|&product| product <= i64::MAX as u64 - 1)
        .unwrap_or(0)
}

#[inline(never)]
pub fn merge(dst: &mut Position, _context: usize, incoming: &Position, _id: u32) {
    if dst.size == 0 {
        dst.header = incoming.header;
    }
    let value = value_sum(dst.value, incoming.value);
    let gross = gross_sum(dst.size.unsigned_abs(), incoming.size.unsigned_abs());
    dst.size = net_sum(dst.size, incoming.size);
    dst.value = revalue(value, gross, dst.size);
    adjust(&mut dst.adjustments[0], incoming.adjustments[0]);
    adjust(&mut dst.adjustments[1], incoming.adjustments[1]);
    adjust(&mut dst.adjustments[2], incoming.adjustments[2]);
}

// Keep a caller in the object and exercise successive merges in the tests.
pub fn combine(dst: &mut Position, context: usize, rows: &[(u32, Position)]) {
    for (id, row) in rows {
        merge(dst, context, row, *id);
    }
}

#[cfg(test)]
mod tests;
